use core::alloc::{GlobalAlloc, Layout};
#[cfg(feature = "std")]
use std::alloc::System;

/// Returns at least `size` writable bytes aligned to `align` (a power of two), or `NULL` on failure.
/// Live allocations must not overlap.
pub type FenriirAllocFn = Option<unsafe extern "C" fn(size: usize, align: usize) -> *mut u8>;

/// Releases a live allocation with its original pointer, size and alignment.
pub type FenriirFreeFn = Option<unsafe extern "C" fn(ptr: *mut u8, size: usize, align: usize)>;

/// Handles a panic without returning.
pub type FenriirPanicFn = Option<unsafe extern "C" fn() -> !>;

static mut CALLBACKS: (FenriirAllocFn, FenriirFreeFn) = (None, None);

/// Installs the host allocator once in either build. Returns false for a missing callback or repeat call.
///
/// Without registration, `std` uses the system allocator. Allocating calls require registration without `std`.
///
/// # Safety
/// Register before any other library call, with no outstanding allocations. The caller must
/// serialize registration and synchronize it with all subsequent uses of this global allocator.
/// Both callbacks must honor their layout contracts, remain valid for the life of the process,
/// work on every calling thread and never unwind or reenter the library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_set_allocator(alloc: FenriirAllocFn, free: FenriirFreeFn) -> bool {
    // SAFETY: The caller guarantees exclusive access during registration.
    if alloc.is_none() || free.is_none() || unsafe { CALLBACKS.0 }.is_some() {
        return false;
    }
    unsafe { CALLBACKS = (alloc, free) };
    true
}

struct HostAllocator;

#[global_allocator]
static HOST_ALLOCATOR: HostAllocator = HostAllocator;

// SAFETY: Registration precedes use and the callback pair cannot be replaced.
unsafe impl GlobalAlloc for HostAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Registration is complete before any allocator use.
        if let Some(alloc) = unsafe { CALLBACKS.0 } {
            return unsafe { alloc(layout.size(), layout.align()) };
        }
        #[cfg(feature = "std")]
        unsafe {
            System.alloc(layout)
        }
        #[cfg(not(feature = "std"))]
        core::ptr::null_mut()
    }

    // Without a host allocator these go straight to `System`, so zeroed tables come lazily from the OS and growing
    // a large buffer can extend it in place instead of copying. With one, the defaults (allocate, fill or copy,
    // free) are all the callbacks allow.
    #[cfg(feature = "std")]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Registration is complete before any allocator use.
        if unsafe { CALLBACKS.0 }.is_none() {
            // SAFETY: The caller upholds `GlobalAlloc`'s contract for `layout`.
            return unsafe { System.alloc_zeroed(layout) };
        }
        // SAFETY: As `alloc`; `alloc` returns `layout.size()` writable bytes when non-null.
        let block = unsafe { self.alloc(layout) };
        if !block.is_null() {
            unsafe { block.write_bytes(0, layout.size()) };
        }
        block
    }

    #[cfg(feature = "std")]
    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Registration is complete before any allocator use.
        if unsafe { CALLBACKS.0 }.is_none() {
            // SAFETY: Without registration `block` came from `System`, and the caller upholds the contract.
            return unsafe { System.realloc(block, layout, new_size) };
        }
        // SAFETY: The caller guarantees `new_size` is non-zero and valid for `layout.align()`.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        let new_block = unsafe { self.alloc(new_layout) };
        if !new_block.is_null() {
            // SAFETY: Both blocks are live and distinct, and the copy fits the smaller of the two sizes.
            unsafe {
                core::ptr::copy_nonoverlapping(block, new_block, layout.size().min(new_size));
                self.dealloc(block, layout);
            }
        }
        new_block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: The callback pair cannot change while allocations are live.
        let free = unsafe { CALLBACKS.1 };
        #[cfg(feature = "std")]
        if free.is_none() {
            // SAFETY: Without registration all blocks come from System.
            return unsafe { System.dealloc(block, layout) };
        }
        // SAFETY: System blocks returned above. A live host block implies both callbacks were installed.
        unsafe { free.unwrap_unchecked()(block, layout.size(), layout.align()) };
    }
}

#[cfg(not(feature = "std"))]
static mut PANIC_FN: FenriirPanicFn = None;

/// Replaces the panic handler without `std`. Pass `NULL` to restore the default. Ignored with `std`.
///
/// # Safety
/// Without `std`, synchronize changes with all library calls and other handler changes.
/// Registered handlers must remain valid for the life of the process and never return, unwind
/// or reenter the library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_set_panic_handler(handler: FenriirPanicFn) {
    #[cfg(not(feature = "std"))]
    // SAFETY: The caller excludes concurrent handler reads and writes.
    unsafe {
        PANIC_FN = handler;
    }
    #[cfg(feature = "std")]
    let _ = handler;
}

#[cfg(not(feature = "std"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // SAFETY: The caller synchronizes handler changes with library use.
    if let Some(handler) = unsafe { PANIC_FN } {
        unsafe { handler() }
    }

    #[cfg(target_os = "none")]
    loop {
        core::hint::spin_loop();
    }
    #[cfg(not(target_os = "none"))]
    {
        unsafe extern "C" {
            fn abort() -> !;
        }
        // SAFETY: C abort has no preconditions.
        unsafe { abort() }
    }
}

// Prebuilt core can reference this linker symbol even when panics abort.
/// cbindgen:ignore
#[cfg(all(not(feature = "std"), not(target_env = "msvc")))]
#[unsafe(no_mangle)]
const extern "C" fn rust_eh_personality() {}

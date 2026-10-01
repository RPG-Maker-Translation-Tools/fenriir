//! Accessors borrow from their handles. `fenriir_builder_finish` consumes the builder.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

/// Returns at least `size` writable bytes aligned to `align` (a power of two), or `NULL` on failure.
/// Live allocations must not overlap.
pub type FenriirAllocFn = unsafe extern "C" fn(size: usize, align: usize) -> *mut u8;

/// Releases a live allocation with its original pointer, size and alignment. Returns nothing.
pub type FenriirFreeFn = unsafe extern "C" fn(ptr: *mut u8, size: usize, align: usize);

/// Replaces the library's panic behavior. Never returns.
pub type FenriirPanicFn = unsafe extern "C" fn() -> !;

/// Registers the host's panic handler. Built without `std`, panics call it instead of trapping; with `std`,
/// this has no effect. Optional. Call it before any other library call.
///
/// # Safety
/// The handler must stay valid for the life of the process, must never return or unwind, and must not
/// reenter the library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_set_panic_handler(handler: FenriirPanicFn) {
    #[cfg(not(feature = "std"))]
    host_alloc::set_panic(handler);
    #[cfg(feature = "std")]
    let _ = handler;
}

/// Registers the host's allocator. Built without the `std` feature, the library has no allocator
/// of its own: register one before calling anything else.
///
/// It has no effect, and need not be called, in a build with `std`, which uses Rust's own
/// allocator. See the README's `no_std` section for the caller-facing contract.
///
/// # Safety
///
/// `alloc`/`free` must be valid for the remaining lifetime of the process, safe to call from any
/// thread this library's functions are called from, and `free` must accept exactly the
/// `(ptr, size, align)` triples a prior call to `alloc` handed out - the same values, not merely an
/// equivalent layout.
/// Neither callback may unwind or reenter the library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_set_allocator(alloc: FenriirAllocFn, free: FenriirFreeFn) {
    #[cfg(not(feature = "std"))]
    host_alloc::set(alloc, free);
    #[cfg(feature = "std")]
    let _ = (alloc, free);
}

// Wires `alloc`'s global allocator to a host-registered allocator, and supplies a panic handler -
// both required, and both absent, when this crate is built without its default `std` feature.
// With `std`, Rust's own allocator and unwinding machinery already cover this, so none of it is
// compiled in. See the README's `no_std` section for the caller-facing contract.
#[cfg(not(feature = "std"))]
mod host_alloc {
    use super::{FenriirAllocFn, FenriirFreeFn, FenriirPanicFn};
    use core::{
        alloc::{GlobalAlloc, Layout},
        ptr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    static ALLOC_FN: AtomicUsize = AtomicUsize::new(0);
    static FREE_FN: AtomicUsize = AtomicUsize::new(0);

    pub fn set(alloc: FenriirAllocFn, free: FenriirFreeFn) {
        ALLOC_FN.store(alloc as usize, Ordering::Release);
        FREE_FN.store(free as usize, Ordering::Release);
    }

    static PANIC_FN: AtomicUsize = AtomicUsize::new(0);

    pub fn set_panic(handler: FenriirPanicFn) {
        PANIC_FN.store(handler as usize, Ordering::Release);
    }

    struct HostAlloc;

    unsafe impl GlobalAlloc for HostAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let f = ALLOC_FN.load(Ordering::Acquire);
            if f == 0 {
                return ptr::null_mut();
            }
            // SAFETY: the only value ever stored is a `FenriirAllocFn` cast to `usize` by
            // `fenriir_set_allocator`.
            let alloc: FenriirAllocFn = unsafe { core::mem::transmute(f) };
            unsafe { alloc(layout.size(), layout.align()) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let f = FREE_FN.load(Ordering::Acquire);
            if f == 0 {
                return;
            }
            // SAFETY: see `alloc` above; `fenriir_set_allocator` always sets both together.
            let free: FenriirFreeFn = unsafe { core::mem::transmute(f) };
            unsafe { free(ptr, layout.size(), layout.align()) };
        }
    }

    #[global_allocator]
    static HOST_ALLOC: HostAlloc = HostAlloc;

    #[panic_handler]
    fn panic(_info: &core::panic::PanicInfo) -> ! {
        let handler = PANIC_FN.load(Ordering::Acquire);
        if handler != 0 {
            // SAFETY: the only nonzero value stored is a `FenriirPanicFn` cast by the setter.
            let handler: FenriirPanicFn = unsafe { core::mem::transmute(handler) };
            // SAFETY: the host guarantees the handler never returns or unwinds.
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
            // SAFETY: C `abort` has no preconditions.
            unsafe { abort() }
        }
    }

    // Prebuilt alloc can reference this symbol even with panic = "abort".
    // The panic handler aborts, so Rust panics never call it.
    /// cbindgen:ignore
    #[cfg(not(target_env = "msvc"))]
    #[unsafe(no_mangle)]
    extern "C" fn rust_eh_personality() {}
}

mod archive;
mod buffer;
mod builder;
mod data;
mod error;
#[cfg(feature = "std")]
mod game;
mod primitives;
mod pro;
mod wolfx;

pub use archive::*;
pub use buffer::{FenriirBuffer, fenriir_buffer_free};
pub use builder::*;
pub use data::*;
pub use error::*;
#[cfg(feature = "std")]
pub use game::*;
pub use primitives::*;
pub use pro::*;
pub use wolfx::*;

/// The version of this library, as UTF-8 (not NUL-terminated) with its length in `out_len`. The
/// pointer lives forever.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_version(out_len: *mut usize) -> *const u8 {
    buffer::lend(env!("CARGO_PKG_VERSION").as_bytes(), out_len)
}

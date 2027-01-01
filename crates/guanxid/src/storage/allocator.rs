//! Process-global zeroizing `sqlite3_mem_methods` allocator without `mlock`.
//!
//! # Global scope warning
//! SQLite's `sqlite3_config(SQLITE_CONFIG_MALLOC, ...)` configures a single process-wide
//! allocator shared by every SQLite/SQLCipher consumer in the same process (including
//! `guanxi-dendrem` if linked in-process). [`init_zeroizing_allocator`] must therefore run
//! strictly before `sqlite3_initialize()` or any `Connection::open`. It intentionally does
//! **not** call `sqlite3_shutdown()`, so it fails closed with
//! [`StorageError::AllocatorAlreadyInitialized`] if another consumer initialized SQLite first.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::{c_int, c_void};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use rusqlite::ffi;
use zeroize::Zeroize;

use super::StorageError;

/// Alignment of both the allocation header and the payload pointer returned to SQLite (`>= 8`).
const HEADER_ALIGN: usize = 16;
/// Header size in bytes preceding every payload block (`size_of::<AllocHeader>() == 16`).
const HEADER_SIZE: usize = std::mem::size_of::<AllocHeader>();
/// Sentinel magic verifying allocations belong to this allocator before reading header fields.
const ALLOC_MAGIC: u64 = 0x4758_5a4d_454d_3031; // "GXZMEM01"

#[repr(C, align(16))]
struct AllocHeader {
    magic: u64,
    payload_len: usize,
}

const _: () = {
    assert!(HEADER_SIZE == 16);
    assert!(std::mem::align_of::<AllocHeader>() == HEADER_ALIGN);
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AllocatorState {
    Uninitialized,
    Installed,
    Failed(i32),
}

static ALLOCATOR_STATE: Mutex<AllocatorState> = Mutex::new(AllocatorState::Uninitialized);

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static REALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static FREE_COUNT: AtomicU64 = AtomicU64::new(0);
static ZEROED_BYTES: AtomicU64 = AtomicU64::new(0);
static ALLOC_FAIL_COUNT: AtomicU64 = AtomicU64::new(0);

/// Cumulative process-wide counters observed by the custom zeroizing SQLite allocator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocatorStats {
    pub installed: bool,
    pub alloc_count: u64,
    pub realloc_count: u64,
    pub free_count: u64,
    pub zeroed_bytes: u64,
    pub alloc_fail_count: u64,
}

/// Returns whether [`init_zeroizing_allocator`] has succeeded in this process.
pub fn is_zeroizing_allocator_installed() -> bool {
    matches!(
        *ALLOCATOR_STATE.lock().unwrap_or_else(|e| e.into_inner()),
        AllocatorState::Installed
    )
}

/// Returns cumulative allocation and zeroization counters for the global SQLite allocator.
pub fn allocator_stats() -> AllocatorStats {
    AllocatorStats {
        installed: is_zeroizing_allocator_installed(),
        alloc_count: ALLOC_COUNT.load(Ordering::Relaxed),
        realloc_count: REALLOC_COUNT.load(Ordering::Relaxed),
        free_count: FREE_COUNT.load(Ordering::Relaxed),
        zeroed_bytes: ZEROED_BYTES.load(Ordering::Relaxed),
        alloc_fail_count: ALLOC_FAIL_COUNT.load(Ordering::Relaxed),
    }
}

/// Abstraction over raw byte allocation used both by `sqlite3_mem_methods` (`System`)
/// and deterministic unit tests that inspect freed bytes and inject OOM failures.
#[cfg_attr(not(test), allow(dead_code))]
trait RawBackend {
    /// # Safety
    /// Caller must ensure `layout.size() > 0`.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8;

    /// # Safety
    /// `ptr` must have been returned by `self.alloc(layout)` with the exact same `layout`.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout);
}

struct SystemBackend;

impl RawBackend for SystemBackend {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded to `std::alloc::System`, which is thread-safe and never re-enters SQLite.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: caller guarantees `ptr` and `layout` match the original `alloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Rounds a positive request size up to a multiple of `HEADER_ALIGN` (16 bytes).
/// Returns `None` for non-positive inputs or values overflowing `c_int`.
fn round_up_size(n_byte: c_int) -> Option<usize> {
    if n_byte <= 0 {
        return None;
    }
    let n = u32::try_from(n_byte).ok()?;
    let rounded = n.checked_add((HEADER_ALIGN - 1) as u32)? & !((HEADER_ALIGN - 1) as u32);
    if i32::try_from(rounded).is_err() {
        return None;
    }
    usize::try_from(rounded).ok()
}

fn block_layout(payload_len: usize) -> Option<Layout> {
    let total = HEADER_SIZE.checked_add(payload_len)?;
    Layout::from_size_align(total, HEADER_ALIGN).ok()
}

/// Allocates a header + payload block using `backend`, storing `payload_len` and `ALLOC_MAGIC`.
///
/// # Safety
/// `backend` must uphold [`RawBackend`]'s invariants for allocations returned by this helper.
unsafe fn zeroing_alloc<B: RawBackend>(backend: &B, n_byte: c_int) -> *mut c_void {
    let Some(payload_len) = round_up_size(n_byte) else {
        ALLOC_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
        return ptr::null_mut();
    };
    let Some(layout) = block_layout(payload_len) else {
        ALLOC_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
        return ptr::null_mut();
    };
    // SAFETY: `layout.size() >= HEADER_SIZE + HEADER_ALIGN > 0`.
    let base = unsafe { backend.alloc(layout) };
    if base.is_null() {
        ALLOC_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
        return ptr::null_mut();
    }
    // SAFETY: `base` is properly aligned to `HEADER_ALIGN` (16) and writable for `HEADER_SIZE` bytes.
    unsafe {
        ptr::write(
            base.cast::<AllocHeader>(),
            AllocHeader {
                magic: ALLOC_MAGIC,
                payload_len,
            },
        );
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        base.add(HEADER_SIZE).cast::<c_void>()
    }
}

/// Reads and validates the header preceding `payload_ptr`. Aborts on magic corruption.
///
/// # Safety
/// `payload_ptr` must be non-null and previously returned by `zeroing_alloc` / `zeroing_realloc`.
unsafe fn read_validated_header(payload_ptr: *mut c_void) -> (*mut u8, usize, Layout) {
    // SAFETY: caller guarantees `payload_ptr` points `HEADER_SIZE` bytes after allocation base.
    let base = unsafe { payload_ptr.cast::<u8>().sub(HEADER_SIZE) };
    let header = unsafe { ptr::read(base.cast::<AllocHeader>()) };
    if header.magic != ALLOC_MAGIC {
        // Memory corruption or foreign pointer: cannot determine safe deallocation layout.
        std::process::abort();
    }
    let Some(layout) = block_layout(header.payload_len) else {
        std::process::abort();
    };
    (base, header.payload_len, layout)
}

/// Zeroizes payload and header using volatile writes (`zeroize` crate) before returning memory.
///
/// # Safety
/// `payload_ptr` must be null or previously returned by `zeroing_alloc`/`zeroing_realloc`
/// with the same `backend`.
unsafe fn zeroing_free<B: RawBackend>(backend: &B, payload_ptr: *mut c_void) {
    if payload_ptr.is_null() {
        return;
    }
    let (base, payload_len, layout) = unsafe { read_validated_header(payload_ptr) };
    // SAFETY: `payload_len` bytes starting at `payload_ptr` are exclusively owned and valid.
    unsafe {
        slice::from_raw_parts_mut(payload_ptr.cast::<u8>(), payload_len).zeroize();
        slice::from_raw_parts_mut(base, HEADER_SIZE).zeroize();
        backend.dealloc(base, layout);
    }
    FREE_COUNT.fetch_add(1, Ordering::Relaxed);
    ZEROED_BYTES.fetch_add(
        u64::try_from(payload_len).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
}

/// Resizes an allocation, ALWAYS preserving the original buffer intact on allocation failure,
/// and zeroizing the full old buffer (including shrunk tails) before freeing on move or shrink.
///
/// # Safety
/// `payload_ptr` must be null or previously returned by `zeroing_alloc`/`zeroing_realloc`
/// with the same `backend`.
unsafe fn zeroing_realloc<B: RawBackend>(
    backend: &B,
    payload_ptr: *mut c_void,
    n_byte: c_int,
) -> *mut c_void {
    if payload_ptr.is_null() {
        return unsafe { zeroing_alloc(backend, n_byte) };
    }
    if n_byte < 0 {
        // Negative size is invalid: fail without destroying the original buffer.
        ALLOC_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
        return ptr::null_mut();
    }
    if n_byte == 0 {
        unsafe { zeroing_free(backend, payload_ptr) };
        return ptr::null_mut();
    }
    let Some(new_payload_len) = round_up_size(n_byte) else {
        // Overflow: leave original buffer completely untouched and signal failure.
        ALLOC_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
        return ptr::null_mut();
    };
    let (old_base, old_payload_len, old_layout) = unsafe { read_validated_header(payload_ptr) };
    if new_payload_len == old_payload_len {
        return payload_ptr;
    }
    let Some(new_layout) = block_layout(new_payload_len) else {
        ALLOC_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
        return ptr::null_mut();
    };
    // Allocate the replacement block FIRST so OOM never loses or zeroes the original buffer.
    let new_base = unsafe { backend.alloc(new_layout) };
    if new_base.is_null() {
        ALLOC_FAIL_COUNT.fetch_add(1, Ordering::Relaxed);
        return ptr::null_mut();
    }
    let copy_len = old_payload_len.min(new_payload_len);
    // SAFETY: `new_base` and `old_base` are disjoint, aligned to `HEADER_ALIGN`, and valid.
    unsafe {
        ptr::write(
            new_base.cast::<AllocHeader>(),
            AllocHeader {
                magic: ALLOC_MAGIC,
                payload_len: new_payload_len,
            },
        );
        let new_payload = new_base.add(HEADER_SIZE);
        ptr::copy_nonoverlapping(payload_ptr.cast::<u8>(), new_payload, copy_len);

        // Zeroize ALL bytes of the old buffer (both moved data and any shrunk tail) before dealloc.
        slice::from_raw_parts_mut(payload_ptr.cast::<u8>(), old_payload_len).zeroize();
        slice::from_raw_parts_mut(old_base, HEADER_SIZE).zeroize();
        backend.dealloc(old_base, old_layout);

        REALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ZEROED_BYTES.fetch_add(
            u64::try_from(old_payload_len).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        new_payload.cast::<c_void>()
    }
}

/// Returns the rounded usable payload size of an allocation.
///
/// # Safety
/// `payload_ptr` must be null or previously returned by `zeroing_alloc`/`zeroing_realloc`.
unsafe fn zeroing_size(payload_ptr: *mut c_void) -> c_int {
    if payload_ptr.is_null() {
        return 0;
    }
    let (_base, payload_len, _layout) = unsafe { read_validated_header(payload_ptr) };
    c_int::try_from(payload_len).unwrap_or(0)
}

extern "C" fn sqlite_mem_malloc(n_byte: c_int) -> *mut c_void {
    // SAFETY: delegates to panic-free SystemBackend allocator.
    unsafe { zeroing_alloc(&SystemBackend, n_byte) }
}

extern "C" fn sqlite_mem_free(ptr: *mut c_void) {
    // SAFETY: SQLite guarantees `ptr` came from `sqlite_mem_malloc`/`sqlite_mem_realloc` or is null.
    unsafe { zeroing_free(&SystemBackend, ptr) }
}

extern "C" fn sqlite_mem_realloc(ptr: *mut c_void, n_byte: c_int) -> *mut c_void {
    // SAFETY: SQLite guarantees `ptr` came from `sqlite_mem_malloc`/`sqlite_mem_realloc` or is null.
    unsafe { zeroing_realloc(&SystemBackend, ptr, n_byte) }
}

extern "C" fn sqlite_mem_size(ptr: *mut c_void) -> c_int {
    // SAFETY: SQLite guarantees `ptr` came from `sqlite_mem_malloc`/`sqlite_mem_realloc` or is null.
    unsafe { zeroing_size(ptr) }
}

extern "C" fn sqlite_mem_roundup(n_byte: c_int) -> c_int {
    round_up_size(n_byte)
        .and_then(|v| c_int::try_from(v).ok())
        .unwrap_or(0)
}

extern "C" fn sqlite_mem_init(_app_data: *mut c_void) -> c_int {
    ffi::SQLITE_OK
}

extern "C" fn sqlite_mem_shutdown(_app_data: *mut c_void) {}

struct SyncMemMethods(ffi::sqlite3_mem_methods);

// SAFETY: `pAppData` is null and all callbacks are pure stateless functions over `System`.
unsafe impl Sync for SyncMemMethods {}

static ZEROING_MEM_METHODS: SyncMemMethods = SyncMemMethods(ffi::sqlite3_mem_methods {
    xMalloc: Some(sqlite_mem_malloc),
    xFree: Some(sqlite_mem_free),
    xRealloc: Some(sqlite_mem_realloc),
    xSize: Some(sqlite_mem_size),
    xRoundup: Some(sqlite_mem_roundup),
    xInit: Some(sqlite_mem_init),
    xShutdown: Some(sqlite_mem_shutdown),
    pAppData: ptr::null_mut(),
});

/// Installs the process-global zeroize-on-free/realloc SQLite memory allocator without `mlock`.
///
/// Must be called before `sqlite3_initialize()` or opening any SQLite/SQLCipher connection.
/// Idempotent once installed. Never calls `sqlite3_shutdown()`.
pub fn init_zeroizing_allocator() -> Result<(), StorageError> {
    let mut state = ALLOCATOR_STATE.lock().unwrap_or_else(|e| e.into_inner());
    match *state {
        AllocatorState::Installed => return Ok(()),
        AllocatorState::Failed(ffi::SQLITE_MISUSE) => {
            return Err(StorageError::AllocatorAlreadyInitialized);
        }
        AllocatorState::Failed(code) => {
            return Err(StorageError::AllocatorConfigFailed { code });
        }
        AllocatorState::Uninitialized => {}
    }

    // SAFETY: serialized by `ALLOCATOR_STATE`; `ZEROING_MEM_METHODS` is `'static` and valid.
    let rc = unsafe {
        ffi::sqlite3_config(
            ffi::SQLITE_CONFIG_MALLOC,
            ptr::addr_of!(ZEROING_MEM_METHODS.0),
        )
    };
    if rc == ffi::SQLITE_OK {
        *state = AllocatorState::Installed;
        Ok(())
    } else {
        *state = AllocatorState::Failed(rc);
        if rc == ffi::SQLITE_MISUSE {
            Err(StorageError::AllocatorAlreadyInitialized)
        } else {
            Err(StorageError::AllocatorConfigFailed { code: rc })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct TrackingBackend {
        fail_next_alloc: RefCell<bool>,
        freed_snapshots: RefCell<Vec<Vec<u8>>>,
    }

    impl TrackingBackend {
        fn new() -> Self {
            Self {
                fail_next_alloc: RefCell::new(false),
                freed_snapshots: RefCell::new(Vec::new()),
            }
        }
    }

    impl RawBackend for TrackingBackend {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if *self.fail_next_alloc.borrow() {
                *self.fail_next_alloc.borrow_mut() = false;
                return ptr::null_mut();
            }
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let bytes = unsafe { slice::from_raw_parts(ptr, layout.size()).to_vec() };
            self.freed_snapshots.borrow_mut().push(bytes);
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[test]
    fn round_up_handles_boundaries_and_overflow() {
        assert_eq!(round_up_size(0), None);
        assert_eq!(round_up_size(-8), None);
        assert_eq!(round_up_size(1), Some(16));
        assert_eq!(round_up_size(16), Some(16));
        assert_eq!(round_up_size(17), Some(32));
        assert_eq!(round_up_size(c_int::MAX), None);
        assert_eq!(round_up_size(c_int::MAX - 14), None);
        assert_eq!(sqlite_mem_roundup(c_int::MAX), 0);
        assert_eq!(sqlite_mem_roundup(-1), 0);
    }

    #[test]
    fn free_zeroes_entire_header_and_payload() {
        let backend = TrackingBackend::new();
        let ptr = unsafe { zeroing_alloc(&backend, 40) };
        assert!(!ptr.is_null());
        assert_eq!(unsafe { zeroing_size(ptr) }, 48);

        let payload = unsafe { slice::from_raw_parts_mut(ptr.cast::<u8>(), 48) };
        for (idx, b) in payload.iter_mut().enumerate() {
            *b = 0xA0u8.wrapping_add(u8::try_from(idx).unwrap());
        }

        unsafe { zeroing_free(&backend, ptr) };
        let freed = backend.freed_snapshots.borrow();
        assert_eq!(freed.len(), 1);
        assert_eq!(freed[0].len(), HEADER_SIZE + 48);
        assert!(
            freed[0].iter().all(|&b| b == 0),
            "every freed header and payload byte must be zeroized"
        );
    }

    #[test]
    fn realloc_shrink_move_and_failed_alloc_preserve_invariants() {
        let backend = TrackingBackend::new();
        let ptr = unsafe { zeroing_alloc(&backend, 64) };
        assert!(!ptr.is_null());
        let original: Vec<u8> = (0..64u8).map(|i| 0x33u8.wrapping_add(i)).collect();
        unsafe {
            ptr::copy_nonoverlapping(original.as_ptr(), ptr.cast::<u8>(), original.len());
        }

        // 1. Failed realloc (simulated OOM) MUST leave original buffer untouched.
        *backend.fail_next_alloc.borrow_mut() = true;
        let failed = unsafe { zeroing_realloc(&backend, ptr, 256) };
        assert!(failed.is_null());
        assert_eq!(backend.freed_snapshots.borrow().len(), 0);
        let intact = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), 64) };
        assert_eq!(intact, original.as_slice());

        // 2. Overflow realloc MUST also preserve original buffer intact.
        let overflowed = unsafe { zeroing_realloc(&backend, ptr, c_int::MAX) };
        assert!(overflowed.is_null());
        assert_eq!(backend.freed_snapshots.borrow().len(), 0);
        assert_eq!(
            unsafe { slice::from_raw_parts(ptr.cast::<u8>(), 64) },
            original.as_slice()
        );

        // 3. Shrink realloc (64 -> 16): new buffer keeps prefix, old full 64-byte block zeroed.
        let shrunk = unsafe { zeroing_realloc(&backend, ptr, 16) };
        assert!(!shrunk.is_null());
        assert_eq!(unsafe { zeroing_size(shrunk) }, 16);
        assert_eq!(
            unsafe { slice::from_raw_parts(shrunk.cast::<u8>(), 16) },
            &original[..16]
        );
        {
            let freed = backend.freed_snapshots.borrow();
            assert_eq!(freed.len(), 1);
            assert_eq!(freed[0].len(), HEADER_SIZE + 64);
            assert!(
                freed[0].iter().all(|&b| b == 0),
                "shrunk old block including tail must be zeroized"
            );
        }

        // 4. Grow/move realloc (16 -> 96): preserves 16-byte prefix, zeroes old 16-byte block.
        let grown = unsafe { zeroing_realloc(&backend, shrunk, 96) };
        assert!(!grown.is_null());
        assert_eq!(unsafe { zeroing_size(grown) }, 96);
        assert_eq!(
            unsafe { slice::from_raw_parts(grown.cast::<u8>(), 16) },
            &original[..16]
        );
        {
            let freed = backend.freed_snapshots.borrow();
            assert_eq!(freed.len(), 2);
            assert_eq!(freed[1].len(), HEADER_SIZE + 16);
            assert!(
                freed[1].iter().all(|&b| b == 0),
                "moved old block must be zeroized"
            );
        }

        // 5. Same-rounded-size realloc returns exact pointer without freeing.
        let same = unsafe { zeroing_realloc(&backend, grown, 90) };
        assert_eq!(same, grown);
        assert_eq!(backend.freed_snapshots.borrow().len(), 2);

        // 6. Final free zeroes the grown block.
        unsafe { zeroing_free(&backend, grown) };
        let freed = backend.freed_snapshots.borrow();
        assert_eq!(freed.len(), 3);
        assert_eq!(freed[2].len(), HEADER_SIZE + 96);
        assert!(freed[2].iter().all(|&b| b == 0));
    }

    #[test]
    fn realloc_null_and_zero_behave_safely() {
        let backend = TrackingBackend::new();
        let ptr = unsafe { zeroing_realloc(&backend, ptr::null_mut(), 24) };
        assert!(!ptr.is_null());
        assert_eq!(unsafe { zeroing_size(ptr) }, 32);
        unsafe {
            slice::from_raw_parts_mut(ptr.cast::<u8>(), 32).fill(0x55);
        }
        // Negative realloc size MUST fail while keeping original buffer allocated and intact.
        let neg_ptr = unsafe { zeroing_realloc(&backend, ptr, -1) };
        assert!(neg_ptr.is_null());
        assert_eq!(backend.freed_snapshots.borrow().len(), 0);
        assert!(unsafe { slice::from_raw_parts(ptr.cast::<u8>(), 32) }
            .iter()
            .all(|&b| b == 0x55));

        let freed_ptr = unsafe { zeroing_realloc(&backend, ptr, 0) };
        assert!(freed_ptr.is_null());
        let freed = backend.freed_snapshots.borrow();
        assert_eq!(freed.len(), 1);
        assert!(freed[0].iter().all(|&b| b == 0));

        // Free/size on null are no-ops.
        unsafe { zeroing_free(&backend, ptr::null_mut()) };
        assert_eq!(unsafe { zeroing_size(ptr::null_mut()) }, 0);
        assert!(unsafe { zeroing_alloc(&backend, 0) }.is_null());
        assert!(unsafe { zeroing_alloc(&backend, -4) }.is_null());
    }
}

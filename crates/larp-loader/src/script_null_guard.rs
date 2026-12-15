//! Opt-in (`LARP_SCRIPT_NULL_GUARD=1`): a script's read through an empty pointer gives zero instead of ending
//! the title (Series 1.0.2.1).
//!
//! The runtime sequence of the Chapter 1 mission "Feng Shui" ends the title on every layer (skuza-oss/vodka
//! #289, #463, #763, #1406, #1640, #1969; larpcity/larp #2898 and others): access violation reading 0x2c at
//! title+0x3de5030. That is the script interpreter's 32-bit load: it takes an address off the script's stack,
//! reads it and puts the value back, and the address there is a null structure's field. What leaves the
//! pointer empty is not known. A load is recognised by its shape (a plain `mov`/`movzx`/`movsx` from memory
//! directly before the interpreter's jump), inside the interpreter only, and only for an address in the first
//! 64 KB, which is never mapped: where the title would otherwise certainly end. The value read is 0, the
//! script goes on, and the log names the script and where in it, for finding the cause.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::EXCEPTION_ACCESS_VIOLATION;
use windows_sys::Win32::System::Diagnostics::Debug::{CONTEXT, EXCEPTION_RECORD, ReadProcessMemory};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const TITLE_HASH: &str = "b99f876b74d4a77f03af5f878223b27bd647b5c35a79d5decd9f716504239e93";
/// The interpreter's opcode handlers.
const INTERPRETER: std::ops::Range<usize> = 0x3de2000..0x3de9700;
/// The load of the reports, and its bytes: `mov edx,[rdx]`, `jmp`.
const LOAD_RVA: usize = 0x3de5030;
const LOAD_CODE: [u8; 7] = [0x8b, 0x12, 0xe9, 0xab, 0x2d, 0, 0];
/// Addresses under this are never mapped.
const NULL_PAGES: usize = 0x1_0000;
/// How many reads are said in the log.
const SAID_MOST: u64 = 12;

static TITLE_BASE: AtomicUsize = AtomicUsize::new(0);
static TAKEN: AtomicU64 = AtomicU64::new(0);

/// Turns the guard on for a mapped Series 1.0.2.1 image. Call before running title code.
pub fn enable_script_null_guard(hash: &str, base: usize) -> bool {
    let on = hash == TITLE_HASH && base.checked_add(LOAD_RVA).and_then(read) == Some(LOAD_CODE);
    TITLE_BASE.store(if on { base } else { 0 }, Ordering::Relaxed);
    on
}

fn read<const N: usize>(address: usize) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    let mut copied = 0;
    // SAFETY: the OS checks the source range; the destination is a live N-byte array.
    let ok = unsafe {
        ReadProcessMemory(GetCurrentProcess(), address as *const _, bytes.as_mut_ptr().cast(), N, &mut copied)
    };
    (ok != 0 && copied == N).then_some(bytes)
}

/// The register a load from memory fills and the load's length, if `code` starts with one that the
/// interpreter's jump follows, directly or after the push of the value (`mov [rax-8],rcx` and its kin).
fn load(code: &[u8]) -> Option<(u8, usize)> {
    let mut at = 0;
    let rex = match *code.first()? {
        b @ 0x40..=0x4f => {
            at = 1;
            b
        }
        _ => 0,
    };
    match (*code.get(at)?, *code.get(at + 1)?) {
        (0x8b, _) => at += 1,
        (0x0f, 0xb6 | 0xb7 | 0xbe | 0xbf) => at += 2,
        _ => return None,
    }
    let modrm = *code.get(at)?;
    at += 1;
    let (mode, rm) = (modrm >> 6, modrm & 7);
    if mode == 3 || (mode == 0 && rm == 5) {
        return None; // a register, or an address in the image
    }
    if rm == 4 {
        let sib = *code.get(at)?;
        at += 1;
        if mode == 0 && sib & 7 == 5 {
            return None;
        }
    }
    at += match mode {
        1 => 1,
        2 => 4,
        _ => 0,
    };
    let rest = code.get(at..)?;
    let pushed = rest.len() > 4 && rest[0] & 0xf8 == 0x48 && rest[1] == 0x89 && rest[3] == 0xf8 && rest[4] == 0xe9;
    (rest.first() == Some(&0xe9) || pushed).then_some(((modrm >> 3 & 7) | (rex & 4) << 1, at))
}

fn set(ctx: &mut CONTEXT, register: u8) {
    let to = match register {
        0 => &mut ctx.Rax,
        1 => &mut ctx.Rcx,
        2 => &mut ctx.Rdx,
        3 => &mut ctx.Rbx,
        6 => &mut ctx.Rsi,
        7 => &mut ctx.Rdi,
        8 => &mut ctx.R8,
        9 => &mut ctx.R9,
        10 => &mut ctx.R10,
        11 => &mut ctx.R11,
        _ => return,
    };
    *to = 0;
}

/// The script's id and the offset in its code, as the interpreter's frame has them.
fn script(ctx: &CONTEXT) -> Option<(u32, usize)> {
    let word = |at: usize| read::<8>(at).map(usize::from_le_bytes);
    let program = word((ctx.Rsp as usize).checked_add(0x50)?)?;
    let id = u32::from_le_bytes(read(program.checked_add(0x10)?)?);
    let code = word(program.checked_add(0xe8)?)?;
    Some((id, (ctx.Rsi as usize).checked_sub(code)?))
}

pub(crate) fn recover(fault: &EXCEPTION_RECORD, ctx: &mut CONTEXT) -> bool {
    let base = TITLE_BASE.load(Ordering::Relaxed);
    base != 0 && recover_for(base, fault, ctx)
}

fn recover_for(base: usize, fault: &EXCEPTION_RECORD, ctx: &mut CONTEXT) -> bool {
    let rva = (ctx.Rip as usize).wrapping_sub(base);
    if fault.ExceptionCode != EXCEPTION_ACCESS_VIOLATION
        || fault.ExceptionFlags != 0
        || fault.NumberParameters != 2
        || fault.ExceptionInformation[0] != 0
        || fault.ExceptionInformation[1] >= NULL_PAGES
        || !INTERPRETER.contains(&rva)
        || fault.ExceptionAddress as usize != ctx.Rip as usize
    {
        return false;
    }
    let Some((register, len)) = read::<24>(ctx.Rip as usize).and_then(|code| load(&code)) else {
        return false;
    };
    if matches!(register, 4 | 5 | 12..) {
        return false; // the interpreter's own state, never a loaded value
    }
    let n = TAKEN.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= SAID_MOST || n.is_power_of_two() {
        let (id, at) = script(ctx).unwrap_or_default();
        tracing::warn!(
            count = n,
            address = format_args!("{:#x}", fault.ExceptionInformation[1]),
            handler = format_args!("title+{rva:#x}"),
            script = format_args!("{id:#010x}"),
            at = format_args!("{at:#x}"),
            "script read through an empty pointer: given 0, where the title would have ended"
        );
    }
    set(ctx, register);
    ctx.Rip += len as u64;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interpreters_loads_are_recognised_and_nothing_else() {
        // As disassembled from the image: register filled, length.
        let jump = [0xe9, 0xab, 0x2d, 0, 0];
        let of = |code: &[u8]| load(&[code, &jump].concat());
        assert_eq!(of(&[0x8b, 0x12]), Some((2, 2))); // mov edx,[rdx]
        assert_eq!(of(&[0x0f, 0xb6, 0x12]), Some((2, 3))); // movzx edx,byte [rdx]
        assert_eq!(of(&[0x0f, 0xbf, 0x4c, 0x11, 0x08]), Some((1, 5))); // movsx ecx,word [rcx+rdx+8]
        assert_eq!(of(&[0x8b, 0x4c, 0x11, 0x18]), Some((1, 4))); // mov ecx,[rcx+rdx+18h]
        assert_eq!(of(&[0x48, 0x8b, 0x4c, 0x11, 0x08]), Some((1, 5))); // mov rcx,[rcx+rdx+8]
        // mov rcx,[rcx+rdx]; mov [rax-8],rcx; jmp
        assert_eq!(of(&[0x48, 0x8b, 0x0c, 0x11, 0x48, 0x89, 0x48, 0xf8]), Some((1, 4)));
        // A load something else follows, a store, a register move, an address in the image.
        assert_eq!(load(&[0x48, 0x8b, 0x02, 0x0f, 0xb7, 0x78, 0x70, 0x48]), None);
        assert_eq!(of(&[0x89, 0x12]), None);
        assert_eq!(of(&[0x8b, 0xd2]), None);
        assert_eq!(of(&[0x8b, 0x15, 1, 2, 3, 4]), None);
        assert_eq!(load(&[0x8b]), None);
    }

    #[test]
    fn only_a_null_read_at_an_interpreter_load_is_taken() {
        let mut image = vec![0u8; 64];
        image[..LOAD_CODE.len()].copy_from_slice(&LOAD_CODE);
        let base = image.as_ptr() as usize - LOAD_RVA;
        assert!(!enable_script_null_guard("other image", base));
        assert!(!enable_script_null_guard(TITLE_HASH, usize::MAX));
        // SAFETY: the Windows structs contain integral fields, pointers and byte arrays.
        let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
        let mut fault: EXCEPTION_RECORD = unsafe { std::mem::zeroed() };
        ctx.Rip = (base + LOAD_RVA) as u64;
        ctx.Rdx = 0x2c;
        fault.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
        fault.ExceptionAddress = ctx.Rip as *mut _;
        fault.NumberParameters = 2;
        fault.ExceptionInformation[1] = 0x2c;
        let refused = |fault: &EXCEPTION_RECORD, ctx: &CONTEXT| {
            let mut ctx = *ctx;
            !recover_for(base, fault, &mut ctx) && ctx.Rdx == 0x2c
        };
        fault.ExceptionInformation[0] = 1; // a write
        assert!(refused(&fault, &ctx));
        fault.ExceptionInformation[0] = 0;
        fault.ExceptionInformation[1] = NULL_PAGES; // an address that could be mapped
        assert!(refused(&fault, &ctx));
        fault.ExceptionInformation[1] = 0x2c;
        ctx.Rip += 2; // not at the load
        fault.ExceptionAddress = ctx.Rip as *mut _;
        assert!(refused(&fault, &ctx));
        ctx.Rip -= 2;
        fault.ExceptionAddress = ctx.Rip as *mut _;
        assert!(!recover_for(base + INTERPRETER.len() * 4, &fault, &mut ctx.clone())); // outside the interpreter

        assert!(enable_script_null_guard(TITLE_HASH, base));
        assert!(recover(&fault, &mut ctx));
        assert!(!enable_script_null_guard(TITLE_HASH, 0));
        assert!(!recover(&fault, &mut ctx));
        assert_eq!((ctx.Rdx, ctx.Rip), (0, (base + LOAD_RVA + 2) as u64));
    }
}

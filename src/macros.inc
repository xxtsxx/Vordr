; =============================================================================
; macros.inc - shared constants, structures and hardening macros
; =============================================================================
; Every non-leaf procedure in this project uses the FRAME_PROLOG /
; FRAME_EPILOG pair.  Together they provide, per call:
;   1. a proper SEH unwind frame        (.pushreg / .setframe / .allocstack)
;   2. a stack canary                   (random cookie, checked on exit)
;   3. a software shadow-stack entry    (return address verified on exit)
; Any violation terminates the process immediately via __fastfail (int 29h),
; which the kernel treats as a non-continuable, non-handlable fault.
; =============================================================================

OPTION CASEMAP:NONE

; ---------------------------------------------------------------------------
; Exit codes (see manifest.md section 10)
; ---------------------------------------------------------------------------
EXIT_OK             equ 0
EXIT_USAGE          equ 1
EXIT_IO             equ 2
EXIT_AUTH           equ 3
EXIT_CORRUPT        equ 4
EXIT_OOM            equ 5
EXIT_NOCPU          equ 6
EXIT_SELFTEST       equ 7
EXIT_NOSPACE        equ 8          ; insufficient free disk space (pre-flight)
EXIT_LOCKED         equ 9          ; vault is locked / wrong master password
EXIT_CHANGED        equ 10         ; C8: vault changed on disk since load (reload-safe)
EXIT_BUSY           equ 11         ; C8: another instance holds the write lock
EXIT_TOOBIG         equ 12         ; read_file: the file exceeds the caller's g_rf_cap


; ---------------------------------------------------------------------------
; __fastfail codes (int 29h, rcx = code).  2/10 are the documented Windows
; codes for cookie / indirect-call failures; codes >= 0F000h are ours.
; ---------------------------------------------------------------------------
FF_STACK_COOKIE     equ 2          ; FAST_FAIL_STACK_COOKIE_CHECK_FAILURE
FF_GUARD_ICALL      equ 10         ; FAST_FAIL_GUARD_ICALL_CHECK_FAILURE
FF_SHADOW_STACK     equ 0F001h     ; software shadow stack mismatch
FF_HEAP_TAG         equ 0F002h     ; temporal heap tag / canary violation
FF_TYPE_MAGIC       equ 0F003h     ; struct type-magic mismatch
FF_BOUNDS           equ 0F004h     ; bounds check failed
FF_OVERFLOW         equ 0F005h     ; integer overflow in size arithmetic
ifdef DBG_TRACE
FF_IAT_RO           equ 01A70h     ; redteam iat: the IAT write was refused (exit only)
endif

; ---------------------------------------------------------------------------
; CPU feature flag bits kept in g_cpu_features (set once in cpu_gate)
; ---------------------------------------------------------------------------
CPUF_AESNI          equ 1          ; leaf 1  ecx[25]
CPUF_PCLMUL         equ 2          ; leaf 1  ecx[1]
CPUF_SSE41          equ 4          ; leaf 1  ecx[19]
CPUF_SHANI          equ 8          ; leaf 7  ebx[29]
CPUF_AVX2           equ 16         ; leaf 7  ebx[5]
CPUF_RDSEED         equ 32         ; leaf 7  ebx[18]

; ---------------------------------------------------------------------------
; Limits (input validation)
; ---------------------------------------------------------------------------
MAX_ARGS            equ 256        ; argv[0] + up to 255 file inputs
MAX_PATH_CHARS      equ 8000h      ; 32768 UTF-16 units (Windows extended-length max)
MAX_PASSWORD_BYTES  equ 1024       ; UTF-8 bytes after conversion
MIN_PASSWORD_BYTES  equ 1

ARGON2_MIN_T        equ 1
ARGON2_MAX_T        equ 16
ARGON2_DEF_T        equ 3
ARGON2_DEF_M_KIB    equ 524288     ; 512 MiB (tuned for ~600-700ms with AVX2)
ARGON2_MIN_M_KIB    equ 8          ; RFC 9106: m >= 8*p KiB (Vordr always uses p = 1)
ARGON2_MAX_M_KIB    equ 4194304    ; 4 GiB - the max the config/CLI accepts (4096 MiB);
                                   ; a header m_cost above this is corrupt/tamper and is
                                   ; rejected BEFORE the KDF runs (pre-auth DoS guard)

KCV_LEN             equ 16         ; key-check value bytes (SHA-256(key) prefix)

; ===========================================================================
; Vordr vault file format (see docs/formats.md).  A fixed 80-byte header (the
; 64-byte parameter block plus a 16-byte key-check value) is used verbatim as
; the GCM AAD.  The KCV = SHA-256(key)[0..15] lets a wrong master password be
; rejected right after the KDF (and makes the scheme key-committing).  The
; salt is generated once at vault creation; each save refreshes only the
; CSPRNG nonce and is committed atomically via a temp file + MoveFileExW.
; ---------------------------------------------------------------------------
VAULT_MAGIC         equ 52445256h  ; "VRDR" little-endian  - the single vault file
; v2: the full-file MAC trailer (FMAC) is MANDATORY.  vault_unlock rejects any
; file whose version != VAULT_VERSION, so a v1 image (which allowed a missing
; FMAC trailer) no longer opens - the attachment section is always authenticated.
VAULT_VERSION       equ 2

VAULT_HDR struct
    magic       dd ?               ; "VRDR"
    version     dd ?               ; 1
    t_cost      dd ?               ; Argon2id passes
    m_cost_kib  dd ?               ; Argon2id memory (KiB)
    lanes       dd ?               ; Argon2id parallelism (always 1)
    salt        db 32 dup (?)      ; CSPRNG salt
    nonce       db 12 dup (?)      ; GCM nonce
VAULT_HDR ends

; Entry record TLV field type tags (UTF-8 values, every length BOUND_CHECKed)
VF_TITLE            equ 1
VF_USERNAME         equ 2
VF_SECRET           equ 3
VF_URL              equ 4
VF_NOTES            equ 5
VF_TOTP             equ 7          ; base32 TOTP secret (RFC 6238)
VF_TEXT             equ 8          ; generic single-line text (custom fields)
VF_IMAGE            equ 9          ; raw encoded image bytes (PNG/JPEG/BMP)
VF_FILE             equ 10         ; generic file attachment (any bytes + filename)
VF_FAV              equ 11         ; reserved marker: entry is a favorite (value "1")
VF_ICON             equ 12         ; reserved: custom icon override, value = 12/16/24 hex
                                   ;   ("GGGGCCCCCCCC" BMP, "GGGGGGGGCCCCCCCC" emoji, or
                                   ;   "GGGGGGGGCCCCCCCCFFFFFFFF" + icon/accent fg colour)
VF_PWHIST           equ 13         ; reserved: one overwritten password + when it was
                                   ;   changed; value = 16 hex FILETIME + old password
VF_DELETED          equ 14         ; reserved: entry is in the trash; value = 16 hex
                                   ;   FILETIME of when it was deleted (soft-delete marker)
VF_GROUP            equ 15         ; layout block: a section heading; value = the title
VF_SPACER           equ 16         ; layout block: a blank gap (no label, no value)
; --- system item: permanent per-vault metadata (docs/SYSITEM_DESIGN.md) --------
; A "system item" is an ordinary entry whose FIRST field is VF_SYSTEM.  It rides the
; existing container (same GCM, same body walk, no parser change) and is hidden from
; every user-facing count/list.  Additive VF_* tags need no VAULT_VERSION bump: an
; older reader skips unknown types, which is how FAV/ICON/PWHIST/DELETED landed.
; Fields are written raw (VFL_RAW), never labelled.
VF_SYSTEM           equ 17         ; marker, MUST be field[0]; value = u8 schema version
VF_SYS_PWVERIFY     equ 18         ; C9: u64 FILETIME the master password was last typed
;                    19            ; retired (earlier grace-period field; do not reuse)
VF_PIN              equ 20         ; PIN / passcode secret (own length + pattern grading)
;                    21+           ; free: the next field / system setting takes 21
SYSITEM_VER         equ 1          ; VF_SYSTEM value byte

; --- PIN secret policy & grading reason codes ----------------------------------
PIN_MINLEN_DEF      equ 6          ; default minimum PIN length (codepoints)
PIN_MINLEN_MIN      equ 4          ; minimum configurable PIN floor
PIN_MINLEN_MAX      equ 32         ; maximum configurable PIN floor
PIN_OK              equ 0          ; meets length + non-trivial
PIN_SHORT           equ 1          ; fewer than minlen codepoints
PIN_TRIVIAL         equ 2          ; trivial pattern (same, +/-1 run, 2/3-cycle, palindrome)
PIN_BADUTF8         equ 3          ; malformed UTF-8 sequence

; --- Configurable TPM Unlock modes & anti-replay envelope ----------------------
TPM_MODE_OFF        equ 0          ; disabled (always prompt for master password)
TPM_MODE_ALONE      equ 1          ; silent machine-bound TPM unseal
TPM_MODE_PIN        equ 2          ; TPM + PIN (Argon2id PIN + pre-commit S0/S1 rotating PCP keys)
TPM_MODE_HELLO      equ 3          ; TPM + Windows Hello (PCP + WebAuthn PRF)
TPM_PIN_TRIES_DEF   equ 3          ; default failed-PIN revocation threshold
TPM_PIN_TRIES_MAX   equ 20         ; maximum configurable failed-PIN threshold
TPM_RSA_MIN         equ 256        ; RSA-2048 ciphertext bytes
TPM_RSA_MID         equ 384        ; RSA-3072
TPM_RSA_MAX         equ 512        ; RSA-4096
TPM_STATE_CAP       equ 640        ; 124 + 512, rounded up for alignment
TPM_BLOB_CAP        equ 1192       ; largest envelope: PIN, 168 + 2 * 512
TPM_ENV_MAGIC       equ 4D505456h  ; "VTPM" little-endian versioned envelope magic
TPM_ENV_VER         equ 1          ; original RSA-2048 format
TPM_ENV_WIDE        equ 2          ; header +8 holds 384 or 512 (ciphertext bytes)
TPM_ENV_HELLO_KEY   equ 3          ; Hello only: u16 RSA bytes + u16 signing profile
HELLO_COMPAT        equ 0          ; permit P-256 as last choice
HELLO_NEW           equ 1          ; exclude P-256 on enrollment
HELLO_STRICT        equ 2          ; also reject P-256 / unknown on unlock
TPM_ERR_POLICY      equ 0A0010001h ; Vordr policy prevented enrollment or unlock
; C9 - periodic master-password reminder under TPM Unlock.
; A REMINDER ONLY: nothing is ever withheld and TPM enrolment is never revoked.  Locking
; someone out of their own vault is the worst possible response to the very situation
; this exists to detect - if the password really has been forgotten, the useful thing is
; to let them in and suggest exporting to a new vault while they still can.  So there is
; no grace window and no enforcement: past the interval the prompt simply appears, and
; dismissing it is always allowed.
C9_DAYS_DEFAULT     equ 30         ; default reminder interval (0 = off)
C9_DAYS_MAX         equ 3650       ; clamp; 10 years is already "effectively off"
FT_PER_DAY          equ 864000000000   ; 100ns ticks per day (10e6 * 60 * 60 * 24)

; Runtime detail-row control ids start here (IDC_DYN_BASE + row*DYN_SLOTS + slot).
; Shared so theme.asm can tell a card row button from a fixed header glyph when it
; fills a frameless ghost button's background.
IDC_DYN_BASE        equ 3000
; Field-history buffer geometry.  Shared rather than gui.asm-local because
; secmem.asm has to lock and panic-wipe the same buffers, and a second copy of
; these numbers would be free to drift out of step with the arrays they size.
MAX_PWHIST          equ 64         ; archived events kept for the open entry
PWHIST_ENTRY        equ 528        ; {u64 ft, label wide[128], value wide[128], u32 act}
MAX_PWORIG          equ 64         ; originals captured at load (= MAXROWS)
PWORIG_STRIDE       equ 512        ; {label wide[128], value wide[128]}
PWHBLOB_ENTRY       equ 512        ; emit scratch per archived event
; A stored field type carries the base kind in its low byte; VF_LABELED in the
; high byte marks a field whose value bytes are prefixed with a custom label:
;   labeled: bytes = u16 labellen | label_utf8 | value_utf8
;   plain:   bytes = value_utf8
VF_LABELED          equ 8000h      ; "this field carries a custom label" flag
VF_KINDMASK         equ 00FFh      ; mask to recover the base kind from a type

; Password generator styles (pwgen_ex) + options
PWS_RANDOM          equ 0          ; n random chars from the class mask (opt low nibble)
PWS_PASSPHRASE      equ 1          ; n words from the embedded list, 11 bits/word
PWS_PRONOUNCE       equ 2          ; n chars, alternating consonant/vowel (readable)
PWS_PIN             equ 3          ; n decimal digits
PWS_HEX             equ 4          ; n lowercase hex chars
PWO_CAP             equ 100h       ; capitalize each word / first letter
PWO_DIGIT           equ 200h       ; append a random digit
PWO_DASH            equ 400h       ; separate passphrase words with '-'
PWO_NOAMBIG         equ 800h       ; random: drop ambiguous glyphs (0O1lI)
; Bound on a single field's custom label, in UTF-8 BYTES.  The label edit accepts
; 127 wide chars, and a BMP character is up to 3 UTF-8 bytes, so this has to be
; 127*3 + NUL or a non-Latin label would not fit - and a label that does not fit
; was silently dropped, turning a labelled field into an unlabelled one.
; Writer-side only: vault_body_validate bounds a label by its field length, not by
; this, so raising it cannot invalidate an existing vault.
MAX_LABEL_BYTES     equ 384

; Display scratch for one stored field value, in WIDE CHARS.  Sized to hold the
; longest value any version could have written: conv_w2u's old 16384-byte cap
; allowed at most 16383 UTF-8 bytes, i.e. 16383 wide chars of ASCII.  A value
; longer than this converts to nothing, shows an EMPTY edit, and is then saved
; back over the real text - so this bound is what stops an existing long field
; destroying itself.  The value edits are EM_LIMITTEXT'd to CONVW_MAX-1 to match,
; and CONV_CAP must cover (CONVW_MAX-1)*3 for a worst-case 3-byte-per-char script.
CONVW_MAX           equ 16384
; GUI->vault_build_entry descriptor marker (in the g_field_list type qword, never
; stored): the value pointer is a raw binary blob {u32 len, bytes}, not wide text.
VFL_RAW             equ 40000000h

; ---------------------------------------------------------------------------
; Struct type magics (TYPE_CHECK targets)
; ---------------------------------------------------------------------------
TM_HEAPBLK          equ 48504C42h  ; "BLPH" heap block header

; ---------------------------------------------------------------------------
; Software shadow stack
; ---------------------------------------------------------------------------
SSTK_CAPACITY       equ 4096       ; max simultaneous frames (entries), PER THREAD
; The shadow stack is per thread, reached through a TLS slot rather than a global.
; TEB_TLS_SLOTS is the offset of the TEB's 64 inline TlsSlots on x64, so the lookup
; is two instructions and no call.  A thread's block is {index, unused} followed
; directly by its SSTK_CAPACITY entries, so entry i is at [block + 16 + i*8].
TEB_TLS_SLOTS       equ 1480h
SSTK_HDR            equ 16

; landing-pad magic for DLPV - emitted in front of every indirect-call target
LP_MAGIC            equ 0D1B7C0DEFACEB00Ch

; =============================================================================
; FRAME_PROLOG localbytes
; -----------------------------------------------------------------------------
; Use immediately after "name PROC FRAME".  localbytes = bytes you need for
; locals INCLUDING the 32-byte shadow space for any calls you make.  The
; macro adds the canary slot and rounds to 16.
;
; Resulting frame layout:
;   [rbp+8]              return address (verified against shadow stack)
;   [rbp]                saved rbp
;   [rbp-8]              stack canary
;   [rbp-16 ... down]    your locals
;   [rsp .. rsp+31]      shadow space for callees (bottom of frame)
;
; Clobbers rax, r10, r11 (all volatile, never argument registers).
; =============================================================================
FRAME_PROLOG macro localbytes
    local no_sstk
    push    rbp
    .pushreg rbp
    mov     rbp, rsp
    .setframe rbp, 0
    sub     rsp, ((localbytes + 8 + 15) AND 0FFFFFFF0h)
    .allocstack ((localbytes + 8 + 15) AND 0FFFFFFF0h)
    .endprolog
    ; ---- plant stack canary ------------------------------------------------
    mov     rax, qword ptr [g_stack_canary]
    mov     qword ptr [rbp-8], rax
    ; ---- push return address onto THIS THREAD's software shadow stack -------
    ; Per thread, through a TLS slot.  It used to be one pair of globals for the
    ; whole process: the secure-desktop worker had to swap in a stack of its own
    ; while the main thread waited, any OS thread that ran framed code (the
    ; vectored handler sees every thread's exceptions) raced the main thread's
    ; pushes, and a watchdog that gave up on the worker left the main thread
    ; verifying against the worker's stack.  (Ported from Myrkr.)
    ;
    ; A thread with no block - one Windows created, or any code before
    ; hardening_init - keeps the canary and skips this, rather than trapping.
    mov     r10d, dword ptr [g_sstk_tls]
    test    r10d, r10d
    jz      no_sstk                         ; 0 = no TLS index yet
    dec     r10d
    mov     r11, gs:[r10*8 + TEB_TLS_SLOTS]
    test    r11, r11
    jz      no_sstk                         ; this thread has no block
    mov     r10, qword ptr [r11]            ; this thread's index
    cmp     r10, SSTK_CAPACITY
    jae     sstk_overflow_fail              ; shared fail stub (hardening.asm)
    mov     rax, qword ptr [rbp+8]          ; our return address
    mov     qword ptr [r11+r10*8+SSTK_HDR], rax
    inc     qword ptr [r11]
no_sstk:
endm

; =============================================================================
; FRAME_EPILOG - place immediately before "ret".
; Verifies canary + shadow stack, restores rsp/rbp.
; Preserves rax/rdx/xmm0 (return values).  Clobbers r8, r10, r11 (and rcx on trap).
; =============================================================================
FRAME_EPILOG macro
    local ok1, ok2, sse_fail
    ; ---- verify stack canary ------------------------------------------------
    mov     r10, qword ptr [g_stack_canary]
    cmp     r10, qword ptr [rbp-8]
    je      ok1
    mov     ecx, FF_STACK_COOKIE
    jmp     ff_trap
ok1:
    ; ---- pop + verify top of the software shadow stack ----------------------
    ; Every OS callback (WndProc, DlgProc, SetWindowSubclass, EnumThreadWindows,
    ; VEH/UEF) uses a raw frame rather than FRAME_PROLOG, so legitimate OS SEH
    ; unwinds never leave stale entries on the per-thread shadow stack.  Enforce
    ; strict top-of-stack equality so returning to an ancestor frame (skipping
    ; intermediate frames via stack pivot or return-address overwrite) traps
    ; immediately with FF_SHADOW_STACK.
    mov     r10d, dword ptr [g_sstk_tls]
    test    r10d, r10d
    jz      ok2
    dec     r10d
    mov     r8, gs:[r10*8 + TEB_TLS_SLOTS]
    test    r8, r8
    jz      ok2
    mov     r11, qword ptr [rbp+8]              ; the return address to match
    mov     r10, qword ptr [r8]                 ; this thread's depth
    test    r10, r10
    jz      sse_fail                            ; empty shadow stack -> ROP
    dec     r10
    cmp     r11, qword ptr [r8+r10*8+SSTK_HDR]
    jne     sse_fail
    mov     qword ptr [r8], r10                 ; pop top-of-stack
    jmp     ok2
sse_fail:
    mov     ecx, FF_SHADOW_STACK
    jmp     ff_trap
ok2:
    mov     rsp, rbp
    pop     rbp
endm

; =============================================================================
; LANDING_PAD - emit before any label that is the target of an indirect call.
; CALL_GUARDED validates the 8-byte magic at [entry-8] before transferring.
;
; Layout must guarantee the magic sits EXACTLY 8 bytes before the proc entry
; no matter how MASM aligns the following PROC (1..16).  We align to 16, then
; emit 8 bytes of filler + the 8-byte magic, leaving the cursor on a 16-byte
; boundary.  Any proc alignment of <=16 then places the entry right there, so
; [entry-8] is always the magic.
; =============================================================================
LANDING_PAD macro
    align   16
    dq      0CCCCCCCCCCCCCCCCh          ; filler (never executed)
    dq      LP_MAGIC
    align   16
endm

; CALL_GUARDED reg - DLPV-validated indirect call through 'reg'
CALL_GUARDED macro reg
    local ok
    mov     r11, LP_MAGIC
    cmp     r11, qword ptr [reg-8]
    je      ok
    mov     ecx, FF_GUARD_ICALL
    jmp     ff_trap
ok:
    call    reg
endm

; =============================================================================
; Integer-overflow-checked arithmetic on unsigned sizes.  Fail-closed.
; =============================================================================
CHECK_ADD_OVF macro dst, src        ; dst = dst + src, fastfail on carry
    local ok
    add     dst, src
    jnc     ok
    mov     ecx, FF_OVERFLOW
    jmp     ff_trap
ok:
endm

; (CHECK_SUB_OVF / CHECK_MUL_OVF were removed: nothing used them, and a control
;  that nothing uses only makes the binary look better defended than it is.)

; =============================================================================
; BOUND_CHECK index, limit - fastfail unless index < limit (unsigned)
; =============================================================================
BOUND_CHECK macro index, limit
    local ok
    cmp     index, limit
    jb      ok
    mov     ecx, FF_BOUNDS
    jmp     ff_trap
ok:
endm

; =============================================================================
; TYPE_CHECK preg, magic32 - verify struct type tag (first dword of struct)
; (parameter must not be named "ptr" - that is a MASM keyword)
; =============================================================================
TYPE_CHECK macro preg, magic32
    local ok
    cmp     dword ptr [preg], magic32
    je      ok
    mov     ecx, FF_TYPE_MAGIC
    jmp     ff_trap
ok:
endm

; =============================================================================
; FASTFAIL code - unconditional immediate termination
; =============================================================================
FASTFAIL macro code
    mov     ecx, code
    jmp     ff_trap
endm

; =============================================================================
; WINCALL fn, arg1, arg2, ...  -- call with the Win64 calling convention.
;
; The first four arguments load into rcx, rdx, r8, r9; the fifth onward land on
; the caller's shadow space at [rsp+32], [rsp+40], ...  An argument written as
; "addr X" passes the ADDRESS of X via lea (required under /highentropyva, where
; a 32-bit absolute "mov reg, offset X" is illegal); any other argument passes
; its value with mov.  An argument already sitting in its destination register
; is skipped.
;
; Register arguments are emitted rcx-LAST (r9, r8, rdx, rcx) so a value arriving
; in rcx can still be used as the source for the later arguments -- e.g.
;   WINCALL VirtualAlloc, 0, rcx, <MEM_RESERVE or MEM_COMMIT>, PAGE_READWRITE
; copies the incoming rcx into rdx before rcx is overwritten with 0.  (Cross
; dependencies among rdx/r8/r9 are not auto-resolved; stage those via r10/r11.)
;
; Clobbers rax (scratch for address / memory stack arguments).
;
; !!! FOOTGUN: because rax is the scratch for `addr X` / 64-bit-memory STACK args
; (5th+), which are emitted BEFORE the register args, DO NOT pass a 1st-4th
; argument that is sourced from rax/eax (e.g. a bare `eax` holding a count) when
; any 5th+ argument is `addr X` or a 64-bit memory value.  The `lea rax,[X]` for
; that stack arg overwrites eax first, so the register arg then loads garbage.
; Stage such a value in a non-rax register (r8d/r9d) and pass THAT instead.  (This
; caused a chaotic, ASLR-dependent cchWideChar bug in ze_compose - 2026-07.)
;
; Ordering: stack arguments (5th+) are stored BEFORE the register arguments are
; loaded.  This is safe unless a register argument's SOURCE is a memory slot that
; a stack-argument DESTINATION overwrites -- which only happens when a proc's
; locals overlap its outgoing-argument area (a small frame passing many args).
; In that rare case (see create_ctl) keep the call hand-written.
; =============================================================================
; load one register argument, matching the destination width to the operand
; (a 32-bit operand zero-extends into the 32-bit dest, exactly like the original
; "mov r8d, edx" hand-code; type()==4 means a 32-bit register or dword memory).
__WREGARG macro op:req, dst:req, dst32:req
    if @InStr(1, <&op&>, <addr >) eq 1
        lea     dst, [@SubStr(<&op&>, 6)]
    elseifidni <&op&>, <&dst&>
        ; already in the destination register -- nothing to do
    elseifidni <&op&>, <&dst32&>
        ; already in the low half of the destination -- nothing to do
    elseif (type (op)) eq 4
        mov     dst32, op
    else
        mov     dst, op
    endif
endm

__WSTKARG macro op:req, off:req
    if @InStr(1, <&op&>, <addr >) eq 1
        lea     rax, [@SubStr(<&op&>, 6)]
        mov     qword ptr [rsp+off], rax
    elseif (opattr (op)) AND 004h          ; absolute constant -> direct store
        mov     qword ptr [rsp+off], op
    elseif (type (op)) eq 4                ; 32-bit reg/mem -> zero-extend via eax
        mov     eax, op
        mov     qword ptr [rsp+off], rax
    elseif (opattr (op)) AND 010h          ; 64-bit register -> direct store
        mov     qword ptr [rsp+off], op
    else                                   ; 64-bit memory value -> via rax
        mov     rax, op
        mov     qword ptr [rsp+off], rax
    endif
endm

WINCALL macro fn:req, args:VARARG
    local n
    n = 0
    for a, <args>
        n = n + 1
        if n eq 1
            __WA1 textequ <a>
        elseif n eq 2
            __WA2 textequ <a>
        elseif n eq 3
            __WA3 textequ <a>
        elseif n eq 4
            __WA4 textequ <a>
        else
            __WSTKARG <a>, %(32 + 8 * (n - 5))
        endif
    endm
    if n ge 4
        __WREGARG %__WA4, r9, r9d
    endif
    if n ge 3
        __WREGARG %__WA3, r8, r8d
    endif
    if n ge 2
        __WREGARG %__WA2, rdx, edx
    endif
    if n ge 1
        __WREGARG %__WA1, rcx, ecx
    endif
    call    fn
endm

; =============================================================================
; Structured conditionals.  ml64 has no high-level .IF/.ELSE/.ENDIF, so these
; build the equivalent from cmp + jcc.  The condition code is given EXPLICITLY
; (e/ne, unsigned a/ae/b/be, signed g/ge/l/le, z/nz/s/ns), which keeps the
; signed-vs-unsigned choice in the author's hands -- no hidden default.
;
;   xIF  rax, e, 0          ; if rax == 0
;       ...
;   xELIF rax, a, 100h      ; else if (unsigned) rax > 0x100
;       ...
;   xELSE
;       ...
;   xENDIF
;
;   xIFT rcx               ; "if rcx != 0" (test rcx,rcx; taken when nonzero)
;   xIFZ rcx               ; "if rcx == 0"
;
; Nesting is supported (a per-depth sequence id is stacked).  The condition is
; the TAKEN condition for the then-block; the macro emits the inverse jump.
; =============================================================================
__cf_seq   = 0
__cf_depth = 0

; map a taken condition code -> the opposite jump mnemonic (to skip the block)
__cf_jinv macro cc, lbl
    ifidni <cc>, <e>
        jne lbl
    elseifidni <cc>, <z>
        jnz lbl
    elseifidni <cc>, <ne>
        je  lbl
    elseifidni <cc>, <nz>
        jz  lbl
    elseifidni <cc>, <a>
        jbe lbl
    elseifidni <cc>, <ae>
        jb  lbl
    elseifidni <cc>, <b>
        jae lbl
    elseifidni <cc>, <be>
        ja  lbl
    elseifidni <cc>, <g>
        jle lbl
    elseifidni <cc>, <ge>
        jl  lbl
    elseifidni <cc>, <l>
        jge lbl
    elseifidni <cc>, <le>
        jg  lbl
    elseifidni <cc>, <s>
        jns lbl
    elseifidni <cc>, <ns>
        js  lbl
    else
        .err <xIF: unknown condition code cc>
    endif
endm

; per-depth state:
;   __cf_chain_<d>   = id of the (stable) end label for this if/elif/else chain
;   __cf_cur_<d>     = id of the CURRENT branch's false label
;   __cf_haselse_<d> = 1 once xELSE has been emitted
xIF macro lhs:req, cc:req, rhs:req
    __cf_seq   = __cf_seq + 1
    __cf_depth = __cf_depth + 1
    @CatStr(<__cf_chain_>, %__cf_depth)   = __cf_seq
    @CatStr(<__cf_cur_>, %__cf_depth)     = __cf_seq
    @CatStr(<__cf_haselse_>, %__cf_depth) = 0
    cmp     lhs, rhs
    __cf_jinv cc, @CatStr(<__cf_false_>, %__cf_seq)
endm

; test-style entry: xIFT reg -> if reg != 0 ; xIFZ reg -> if reg == 0
xIFT macro reg:req
    __cf_seq   = __cf_seq + 1
    __cf_depth = __cf_depth + 1
    @CatStr(<__cf_chain_>, %__cf_depth)   = __cf_seq
    @CatStr(<__cf_cur_>, %__cf_depth)     = __cf_seq
    @CatStr(<__cf_haselse_>, %__cf_depth) = 0
    test    reg, reg
    jz      @CatStr(<__cf_false_>, %__cf_seq)
endm
xIFZ macro reg:req
    __cf_seq   = __cf_seq + 1
    __cf_depth = __cf_depth + 1
    @CatStr(<__cf_chain_>, %__cf_depth)   = __cf_seq
    @CatStr(<__cf_cur_>, %__cf_depth)     = __cf_seq
    @CatStr(<__cf_haselse_>, %__cf_depth) = 0
    test    reg, reg
    jnz     @CatStr(<__cf_false_>, %__cf_seq)
endm

xELSE macro
    __cf_a = @CatStr(<__cf_chain_>, %__cf_depth)
    __cf_b = @CatStr(<__cf_cur_>, %__cf_depth)
    @CatStr(<__cf_haselse_>, %__cf_depth) = 1
    jmp     @CatStr(<__cf_end_>, %__cf_a)
    @CatStr(<__cf_false_>, %__cf_b):
endm

; else-if: close the current then with a jump to end, open a fresh compare
xELIF macro lhs:req, cc:req, rhs:req
    __cf_a = @CatStr(<__cf_chain_>, %__cf_depth)
    __cf_b = @CatStr(<__cf_cur_>, %__cf_depth)
    jmp     @CatStr(<__cf_end_>, %__cf_a)
    @CatStr(<__cf_false_>, %__cf_b):
    __cf_seq = __cf_seq + 1
    @CatStr(<__cf_cur_>, %__cf_depth) = __cf_seq
    cmp     lhs, rhs
    __cf_jinv cc, @CatStr(<__cf_false_>, %__cf_seq)
endm

xENDIF macro
    __cf_a = @CatStr(<__cf_chain_>, %__cf_depth)
    __cf_b = @CatStr(<__cf_cur_>, %__cf_depth)
    if (@CatStr(<__cf_haselse_>, %__cf_depth)) eq 0
        @CatStr(<__cf_false_>, %__cf_b):    ; no else: false target == end
    endif
    @CatStr(<__cf_end_>, %__cf_a):
    __cf_depth = __cf_depth - 1
endm

; =============================================================================
; Structured top-tested loops (ml64 also has no .WHILE).  Same explicit-cc rule.
;
;   xWHILE qword ptr [rbp-40], ne, 0     ; while (remaining != 0)
;       ...
;       xIFZ eax                          ; (xBREAK / xCONTINUE work too)
;           xBREAK
;       xENDIF
;   xENDW
;
;   xWHILET reg   ; while reg != 0   (test reg,reg)
;   xWHILEZ reg   ; while reg == 0
;
; Nesting supported; xBREAK / xCONTINUE target the innermost loop.
; =============================================================================
__lp_seq   = 0
__lp_depth = 0

xWHILE macro lhs:req, cc:req, rhs:req
    __lp_seq   = __lp_seq + 1
    __lp_depth = __lp_depth + 1
    @CatStr(<__lp_id_>, %__lp_depth) = __lp_seq
    @CatStr(<__lp_top_>, %__lp_seq):
    cmp     lhs, rhs
    __cf_jinv cc, @CatStr(<__lp_end_>, %__lp_seq)
endm
xWHILET macro reg:req
    __lp_seq   = __lp_seq + 1
    __lp_depth = __lp_depth + 1
    @CatStr(<__lp_id_>, %__lp_depth) = __lp_seq
    @CatStr(<__lp_top_>, %__lp_seq):
    test    reg, reg
    jz      @CatStr(<__lp_end_>, %__lp_seq)
endm
xWHILEZ macro reg:req
    __lp_seq   = __lp_seq + 1
    __lp_depth = __lp_depth + 1
    @CatStr(<__lp_id_>, %__lp_depth) = __lp_seq
    @CatStr(<__lp_top_>, %__lp_seq):
    test    reg, reg
    jnz     @CatStr(<__lp_end_>, %__lp_seq)
endm
xENDW macro
    __lp_t = @CatStr(<__lp_id_>, %__lp_depth)
    jmp     @CatStr(<__lp_top_>, %__lp_t)
    @CatStr(<__lp_end_>, %__lp_t):
    __lp_depth = __lp_depth - 1
endm
xBREAK macro
    __lp_t = @CatStr(<__lp_id_>, %__lp_depth)
    jmp     @CatStr(<__lp_end_>, %__lp_t)
endm
xCONTINUE macro
    __lp_t = @CatStr(<__lp_id_>, %__lp_depth)
    jmp     @CatStr(<__lp_top_>, %__lp_t)
endm

; =============================================================================
; ASCII string in .const with automatic length constant:
;   CSTR msg_hello, "hello", 13, 10
; defines  msg_hello  and  msg_hello_len
; =============================================================================
CSTR macro name, text:VARARG
    name db text
    name&_len equ $ - name
endm

; UTF-16 string literal:  WSTR cmd_encrypt, <encrypt>
; (text inside <> may not contain commas; use multiple WSTRs or raw dw)
; Every wide string MUST start 2-aligned: an odd-address WSTR passed to a Win32
; -W API (SetDlgItemTextW, RegisterClassW) renders/registers empty on this
; platform.  `even` here aligns every WSTR, so no block can drift odd.
WSTR macro name, text
    even
    name label word
    forc c, <text>
        dw '&c'
    endm
    dw 0
endm

; ---------------------------------------------------------------------------
; Globals owned by hardening.asm, referenced by the frame macros everywhere
; ---------------------------------------------------------------------------
externdef g_stack_canary:qword
externdef g_ptr_cookie:qword            ; read-only pointer-encoding cookie (.roinit)
externdef g_sstk_tls:dword              ; TLS index + 1 of the per-thread shadow stack
externdef g_cpu_features:dword
externdef sstk_overflow_fail:near
externdef ff_trap:near                  ; central fail handler (main.asm)

; ---------------------------------------------------------------------------
; Animation slots (anim.asm drives them; gui_anim_apply repaints for each)
; ---------------------------------------------------------------------------
ANIM_SLOTS          equ 13
ANIM_TIMER          equ 6               ; WM_TIMER id on the vault window
ANIM_LBSB           equ 0               ; list thumb alpha 0..255
ANIM_DSB            equ 1               ; detail-pane thumb alpha 0..255
ANIM_PILL           equ 2               ; selection pill, content y in px
ANIM_LHOT           equ 3               ; hovered list row, tint 0..255
ANIM_LOLD           equ 4               ; row the pointer just left, fading out
ANIM_XFADE          equ 5               ; detail / theme / settings cross-fade overlay alpha
ANIM_GHOT           equ 6               ; hovered ghost button's halo 0..255
ANIM_GOLD           equ 7               ; ghost button just left, fading out
ANIM_ULINE          equ 8               ; focused Edit center-out underline 0..1024
ANIM_TOG            equ 9               ; pill toggle switch slide 0..1024
ANIM_DONUT          equ 10              ; Home Vault-Health donut sweep 0..1024
ANIM_FAVPOP         equ 11              ; header Favorite star pop 0..1024
ANIM_COPY           equ 12              ; copy checkmark + countdown pill 0..1024

BACKDROP_COUNT      equ 17              ; 0..15 GPU procedural styles, 16 = Flat
BACKDROP_FLAT       equ 16
externdef anim_set:near, anim_get:near, anim_active:near
externdef g_anim_on:dword, g_anim_tmr:dword

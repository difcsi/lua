/*
** lunwind.c
** Lua frames for a DWARF unwinder (bytecode-keyed unwinding; x86-64 ELF)
** See lunwind.h
**
** This file holds
**   1. the code arena: where the instructions of every function live;
**   2. the frame rules: DWARF frame information, written by hand, for
**      Lua frames and for the native-call transition;
**   3. the transition itself, lua_callnative();
**   4. the names and line numbers of functions, given to the debugger
**      through the GDB JIT interface.
*/

#define lunwind_c
#define LUA_CORE

#include "lprefix.h"

#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lua.h"

#include "ldebug.h"
#include "lmem.h"
#include "lobject.h"
#include "lstate.h"
#include "lunwind.h"


/*
** {==================================================================
** 1. The code arena
** ===================================================================
*/

/*
** A function's instructions are moved here when it is finished, into a
** slot of their own.  A second range of the same size, the "shadow",
** follows the arena: the PC of a Lua frame, as far as an unwinder is
** concerned, is the address of its next instruction plus the arena size.
** The shadow is never read, written or executed.  It exists so that
** those PCs fall inside this binary, in a code-flagged section, where one
** entry of frame information covers them all; and using it rather than
** the instructions' own addresses keeps a debugger's return-address
** breakpoints out of live code.
**
** The arena is one per process, shared by all states, and is not
** protected against use from several OS threads at once.
*/
#define ARENA_SIZE	0x4000000
#define ARENA_ALIGN	16

extern char luaW_arena[], luaW_shadow[];

#define ARENA_STR_(x)	#x
#define ARENA_STR(x)	ARENA_STR_(x)

__asm__(
"    .pushsection luacode_arena,\"awx\",@nobits\n"
"    .balign 4096\n"
"    .globl luaW_arena\n"
"    .type luaW_arena, @object\n"
"luaW_arena:\n"
"    .skip " ARENA_STR(ARENA_SIZE) "\n"
"    .size luaW_arena, .-luaW_arena\n"
"    .globl luaW_shadow\n"
"    .type luaW_shadow, @function\n"
"luaW_shadow:\n"
"    .skip " ARENA_STR(ARENA_SIZE) "\n"
"    .size luaW_shadow, .-luaW_shadow\n"
"    .popsection\n");

/*
** Slots are laid out end to end, so the arena can be walked.  A dead
** slot keeps its header and is reused only by code of exactly its
** size, so the slots never move.
*/
typedef struct Slot {
  Proto *owner;  /* NULL: dead */
  size_t nbytes;  /* of the code that follows, rounded up */
} Slot;

#define slotcode(s)	(cast_charp(s) + sizeof(Slot))
#define slotnext(s)	cast(Slot *, slotcode(s) + (s)->nbytes)

/* dead slots are chained through the first word of their code */
#define slotlink(s)	(*cast(Slot **, slotcode(s)))

#define NBUCKETS	512
#define MAXSEARCH	8

static size_t arenaused;  /* bytes handed out so far */
static Slot *freeslots[NBUCKETS];

static void slotreused (size_t offset);


void luaW_adoptcode (lua_State *L, Proto *f, int owned) {
  size_t n = cast_sizet(f->sizecode) * sizeof(Instruction);
  size_t nbytes = (n + ARENA_ALIGN - 1) & ~cast_sizet(ARENA_ALIGN - 1);
  Slot *s = NULL;
  Slot **link;
  int i;
  if (nbytes == 0) nbytes = ARENA_ALIGN;
  link = &freeslots[(nbytes / ARENA_ALIGN) % NBUCKETS];
  for (i = 0; *link != NULL && i < MAXSEARCH; i++) {
    if ((*link)->nbytes == nbytes) {
      s = *link;
      *link = slotlink(s);
      slotreused(cast_sizet(cast_charp(s) - luaW_arena));
      break;
    }
    link = &slotlink(*link);
  }
  if (s == NULL) {
    if (arenaused + sizeof(Slot) + nbytes > ARENA_SIZE)
      return;  /* full: the code stays where it is */
    s = cast(Slot *, luaW_arena + arenaused);
    arenaused += sizeof(Slot) + nbytes;
    s->nbytes = nbytes;
  }
  memcpy(slotcode(s), f->code, n);
  if (owned)
    luaM_freearray(L, f->code, cast_sizet(f->sizecode));
  f->code = cast(Instruction *, slotcode(s));
  s->owner = f;
}


int luaW_freecode (Proto *f) {
  char *code = cast_charp(f->code);
  if (code >= luaW_arena && code < luaW_arena + ARENA_SIZE) {
    Slot *s = cast(Slot *, code - sizeof(Slot));
    Slot **bucket = &freeslots[(s->nbytes / ARENA_ALIGN) % NBUCKETS];
    s->owner = NULL;
    slotlink(s) = *bucket;
    *bucket = s;
    return 1;
  }
  return 0;
}

/* }================================================================== */


/*
** {==================================================================
** 2. The frame rules
** ===================================================================
*/

/*
** The rules below are assembler source, and refer to structure layouts
** by name.  The compiler supplies the values: this function exists only
** to print them into the assembly as absolute symbols.
*/
#define CTX(field) \
  (cast_int(offsetof(lua_State, unwind.field)) - \
   cast_int(offsetof(lua_State, base_ci)))

__attribute__((used)) static void unwindconstants (void) {
  __asm__(
    ".set LUAW_previous, %c0\n"
    ".set LUAW_callstatus, %c1\n"
    ".set LUAW_cist_c, %c2\n"
    ".set LUAW_savedpc, %c3\n"
    ".set LUAW_shadow, %c4\n"
    ".set LUAW_ctx_pc, %c5\n"
    ".set LUAW_ctx_rsp, %c6\n"
    ".set LUAW_ctx_rbp, %c7\n"
    ".set LUAW_ctx_rbx, %c8\n"
    ".set LUAW_ctx_r12, %c9\n"
    ".set LUAW_ctx_r13, %c10\n"
    ".set LUAW_ctx_r14, %c11\n"
    ".set LUAW_ctx_r15, %c12\n"
    ".set LUAW_from, %c13\n"
    ".set LUAW_ci, %c14\n"
    : : "i"(offsetof(CallInfo, previous)),
        "i"(offsetof(CallInfo, callstatus)),
        "i"(CIST_C),
        "i"(offsetof(CallInfo, u.l.savedpc)),
        "i"(ARENA_SIZE),
        "i"(CTX(pc)), "i"(CTX(rsp)), "i"(CTX(rbp)), "i"(CTX(rbx)),
        "i"(CTX(r12)), "i"(CTX(r13)), "i"(CTX(r14)), "i"(CTX(r15)),
        "i"(cast_int(offsetof(lua_State, unwindfrom)) -
            cast_int(offsetof(lua_State, base_ci))),
        "i"(offsetof(lua_State, ci)));
}

/*
** How a Lua frame is described to the unwinder (x86-64 DWARF register
** numbers: rbx 3, rbp 6, rsp 7, r12-r15 12-15, return address 16):
**
**   r12  carries P, the CallInfo of the frame being described.
**   RA   is P's PC: its saved pc (the instruction after the call it is
**        making) plus the shadow distance.  Unwinders look up RA-1,
**        which falls inside the call instruction.
**   CFA  is synthetic: rsp + 1.  The unwinder sets a caller's rsp to its
**        callee's CFA, so this alone makes the CFA rise by one per Lua
**        frame, which is what gdb requires of successive frames.
**   rsp  has a rule only because the end of the chain needs one.  For a
**        Lua caller it yields the CFA, taken from the expression's
**        initial stack (reading rsp there instead makes gdb's cost
**        cubic in the depth of the stack).
**
** The caller of a frame is its 'previous', stepping over the CallInfos
** of C functions.  A thread's chain ends at its 'base_ci'.  If the
** thread was entered while another was running (a coroutine by its
** resumer, as a rule), that one's frames come next: the walk carries on
** at its 'ci'.  Otherwise the rules hand back the context saved when the
** thread was entered (luaW_Context, at a fixed offset from base_ci in
** the lua_State): a PC in the C function that entered it, and the
** registers that function's frame information is expressed in.  From
** there on the compiler's frame information applies.
**
** Each rule is a DW_CFA_val_expression, evaluated with the frame's CFA
** already on the DWARF stack; luaw_rule assembles one from three parts,
** named by the macros that emit them:
**   start   leaves the candidate frame Q on the DWARF stack
**   lua     turns the Lua frame (or NULL) that the walk found into the value
**   native  turns base_ci into the value
*/
__asm__(
"    .macro luaw_bra target\n"
"    .byte 0x28\n"                              /* DW_OP_bra */
"    .short \\target - 1f\n"
"1:\n"
"    .endm\n"
"    .macro luaw_skip target\n"
"    .byte 0x2f\n"                              /* DW_OP_skip */
"    .short \\target - 1f\n"
"1:\n"
"    .endm\n"

/* With Q on the stack: follow 'previous' over C frames, and from one
   thread's base_ci to the 'ci' of the thread below it.  Falls out at
   .Llua<id> with a Lua frame or NULL on top; jumps to .Lnative<id> with
   the last base_ci on top when there is no thread below. */
"    .macro luaw_walk id\n"
".Lloop\\id:\n"
"    .byte 0x12\n"                              /* dup */
"    luaw_bra .Lnonnull\\id\n"
"    luaw_skip .Llua\\id\n"
".Lnonnull\\id:\n"
"    .byte 0x12\n"                              /* dup */
"    .byte 0x23\n    .uleb128 LUAW_callstatus\n"
"    .byte 0x94, 4\n"                           /* deref_size 4 */
"    .byte 0x10\n    .uleb128 LUAW_cist_c\n"    /* constu CIST_C */
"    .byte 0x1a\n"                              /* and */
"    luaw_bra .Lisc\\id\n"
"    luaw_skip .Llua\\id\n"
".Lisc\\id:\n"
"    .byte 0x12\n"                              /* dup               Q Q */
"    .byte 0x23\n    .uleb128 LUAW_previous\n"
"    .byte 0x06\n"                              /* deref             Q Qprev */
"    .byte 0x12\n"                              /* dup */
"    luaw_bra .Lmore\\id\n"
"    .byte 0x13\n"                              /* drop              base_ci */
"    .byte 0x12\n"                              /* dup */
"    .byte 0x11\n    .sleb128 LUAW_from\n"     /* consts unwindfrom - base_ci */
"    .byte 0x22, 0x06\n"                        /* plus; deref       base_ci from */
"    .byte 0x12\n"                              /* dup */
"    luaw_bra .Lbelow\\id\n"
"    .byte 0x13\n"                              /* drop              base_ci */
"    luaw_skip .Lnative\\id\n"
".Lbelow\\id:\n"
"    .byte 0x16, 0x13\n"                        /* swap; drop        from */
"    .byte 0x23\n    .uleb128 LUAW_ci\n"
"    .byte 0x06\n"                              /* deref             from->ci */
"    luaw_skip .Lloop\\id\n"
".Lmore\\id:\n"
"    .byte 0x16, 0x13\n"                        /* swap; drop        Qprev */
"    luaw_skip .Lloop\\id\n"
".Llua\\id:\n"
"    .endm\n"

"    .macro luaw_rule reg, start, lua, native, ctx=0\n"
"    .byte 0x16\n"                              /* DW_CFA_val_expression */
"    .uleb128 \\reg\n"
"    .uleb128 .Lend\\@ - .Lbeg\\@\n"
".Lbeg\\@:\n"
"    \\start\n"
"    luaw_walk \\@\n"
"    \\lua \\reg\n"
"    luaw_skip .Lend\\@\n"
".Lnative\\@:\n"
"    \\native \\ctx\n"
".Lend\\@:\n"
"    .endm\n"

/* start: the caller of the frame in r12 */
"    .macro luaw_from_frame\n"
"    .byte 0x7c\n    .sleb128 LUAW_previous\n"  /* breg12 previous */
"    .byte 0x06\n"                              /* deref */
"    .endm\n"
/* start: the CallInfo the transition stashed at CFA-16 */
"    .macro luaw_from_stash\n"
"    .byte 0x09, 0xf0, 0x22, 0x06\n"            /* const1s -16; plus; deref */
"    .endm\n"

/* lua: the frame itself */
"    .macro luaw_lua_frame reg\n"
"    .endm\n"
/* lua: its PC, or 0 for no frame */
"    .macro luaw_lua_pc reg\n"
"    .byte 0x12\n"                              /* dup */
"    luaw_bra 2f\n"
"    luaw_skip 3f\n"
"2:\n"
"    .byte 0x23\n    .uleb128 LUAW_savedpc\n"
"    .byte 0x06\n"                              /* deref */
"    .byte 0x23\n    .uleb128 LUAW_shadow\n"
"3:\n"
"    .endm\n"
/* lua: this frame's CFA, which lies under Q on the stack */
"    .macro luaw_lua_cfa reg\n"
"    .byte 0x13\n"                              /* drop */
"    .endm\n"
/* lua: the register unchanged */
"    .macro luaw_lua_same reg\n"
"    .byte 0x13, 0x70 + \\reg, 0\n"             /* drop; breg<reg> 0 */
"    .endm\n"

/* native: a word of the saved context */
"    .macro luaw_native_ctx off\n"
"    .byte 0x11\n    .sleb128 \\off\n"          /* consts off */
"    .byte 0x22, 0x06\n"                        /* plus; deref */
"    .endm\n"
/* native: nothing to hand back to; 0 ends the trace */
"    .macro luaw_native_end off\n"
"    .byte 0x13, 0x30\n"                        /* drop; lit0 */
"    .endm\n"

"    .pushsection .debug_frame,\"\",@progbits\n"
".Lluaw_cie:\n"
"    .long .Lluaw_cie_end - .Lluaw_cie_start\n"
".Lluaw_cie_start:\n"
"    .long 0xffffffff\n"                        /* CIE id */
"    .byte 3\n"                                 /* version */
"    .asciz \"\"\n"                             /* augmentation */
"    .uleb128 1\n"                              /* code alignment */
"    .sleb128 -8\n"                             /* data alignment */
"    .uleb128 16\n"                             /* return address register */
"    .byte 0x0c\n    .uleb128 7\n    .uleb128 8\n"   /* DW_CFA_def_cfa rsp, 8 */
"    .byte 0x90\n    .uleb128 1\n"                   /* DW_CFA_offset ra, cfa-8 */
"    .balign 8\n"
".Lluaw_cie_end:\n"

/* The same again for Lua frames, with the augmentation "zV": V for
   virtual, frames that are not laid out on the machine stack.  A
   debugger that knows the letter need not insist that such a frame's CFA
   lie above its callee's; one that does not know it skips it, as the z
   prefix allows. */
".Lluaw_vcie:\n"
"    .long .Lluaw_vcie_end - .Lluaw_vcie_start\n"
".Lluaw_vcie_start:\n"
"    .long 0xffffffff\n"
"    .byte 3\n"
"    .asciz \"zV\"\n"
"    .uleb128 1\n"
"    .sleb128 -8\n"
"    .uleb128 16\n"
"    .uleb128 0\n"                              /* augmentation data length */
"    .byte 0x0c\n    .uleb128 7\n    .uleb128 8\n"
"    .byte 0x90\n    .uleb128 1\n"
"    .balign 8\n"
".Lluaw_vcie_end:\n"

/* Any PC in the shadow range: a Lua frame. */
"    .long .Lluaw_lua_end - .Lluaw_lua_start\n"
".Lluaw_lua_start:\n"
"    .long .Lluaw_vcie\n"
"    .quad luaW_shadow\n"
"    .quad LUAW_shadow\n"
"    .uleb128 0\n"                              /* augmentation data length */
"    .byte 0x0c\n    .uleb128 7\n    .uleb128 1\n"   /* DW_CFA_def_cfa rsp, 1 */
"    luaw_rule 12, luaw_from_frame, luaw_lua_frame, luaw_native_ctx, LUAW_ctx_r12\n"
"    luaw_rule 16, luaw_from_frame, luaw_lua_pc,    luaw_native_ctx, LUAW_ctx_pc\n"
"    luaw_rule 7,  luaw_from_frame, luaw_lua_cfa,   luaw_native_ctx, LUAW_ctx_rsp\n"
"    luaw_rule 6,  luaw_from_frame, luaw_lua_same,  luaw_native_ctx, LUAW_ctx_rbp\n"
"    luaw_rule 3,  luaw_from_frame, luaw_lua_same,  luaw_native_ctx, LUAW_ctx_rbx\n"
"    luaw_rule 13, luaw_from_frame, luaw_lua_same,  luaw_native_ctx, LUAW_ctx_r13\n"
"    luaw_rule 14, luaw_from_frame, luaw_lua_same,  luaw_native_ctx, LUAW_ctx_r14\n"
"    luaw_rule 15, luaw_from_frame, luaw_lua_same,  luaw_native_ctx, LUAW_ctx_r15\n"
"    .balign 8\n"
".Lluaw_lua_end:\n"

/* The transition shim (below), as debuggers are to see it: from the push
   to the return address of its call, its caller is found from the
   stashed CallInfo. */
"    .long .Lluaw_tr_end - .Lluaw_tr_start\n"
".Lluaw_tr_start:\n"
"    .long .Lluaw_cie\n"
"    .quad luaW_transitionshim\n"
"    .quad .Lluaw_shim_end - luaW_transitionshim\n"
"    .byte 0x02, .Lluaw_shim_pushed - luaW_transitionshim\n"   /* DW_CFA_advance_loc1 */
"    .byte 0x0e\n    .uleb128 16\n"                            /* DW_CFA_def_cfa_offset 16 */
"    .byte 0x0a\n"                                             /* DW_CFA_remember_state */
"    luaw_rule 12, luaw_from_stash, luaw_lua_frame, luaw_native_end\n"
"    luaw_rule 16, luaw_from_stash, luaw_lua_pc,    luaw_native_end\n"
"    .byte 0x02, .Lluaw_shim_returned - .Lluaw_shim_pushed\n"
"    .byte 0x0b\n"                                             /* DW_CFA_restore_state */
"    .byte 0x02, .Lluaw_shim_popped - .Lluaw_shim_returned\n"
"    .byte 0x0e\n    .uleb128 8\n"                             /* DW_CFA_def_cfa_offset 8 */
"    .balign 8\n"
".Lluaw_tr_end:\n"
"    .popsection\n"
);

/* }================================================================== */


/*
** {==================================================================
** 3. The native-call transition
** ===================================================================
*/

/*
** void luaW_transitionshim (void (*thunk)(void *), void *env, CallInfo *ci);
**
** Calls thunk(env), with 'ci' stashed at CFA-16.  It has two
** descriptions:
**   .eh_frame    -- the truth, from the .cfi directives here.  Run-time
**                   unwinders (C++ exceptions, backtrace()) return to the
**                   native caller as usual.
**   .debug_frame -- the hand-written entry above, which debuggers prefer.
*/
void luaW_transitionshim (void (*thunk) (void *), void *env, CallInfo *ci);

__asm__(
"    .pushsection .text\n"
"    .hidden luaW_transitionshim\n"
"    .globl luaW_transitionshim\n"
"    .type luaW_transitionshim, @function\n"
"luaW_transitionshim:\n"
"    .cfi_startproc\n"
"    pushq %rdx\n"
".Lluaw_shim_pushed:\n"
"    .cfi_adjust_cfa_offset 8\n"
"    movq %rdi, %rax\n"
"    movq %rsi, %rdi\n"
"    call *%rax\n"
".Lluaw_shim_returned:\n"
"    addq $8, %rsp\n"
".Lluaw_shim_popped:\n"
"    .cfi_adjust_cfa_offset -8\n"
"    ret\n"
"    .cfi_endproc\n"
".Lluaw_shim_end:\n"
"    .size luaW_transitionshim, .-luaW_transitionshim\n"
"    .popsection\n"
);

__thread lua_State *luaW_running = NULL;


LUA_API void lua_callnative (lua_State *L, void (*thunk) (void *),
                             void *env) {
  luaW_registernames();
  luaW_transitionshim(thunk, env, L->ci);
}

/* }================================================================== */


/*
** {==================================================================
** 4. Names and line numbers
** ===================================================================
*/

/*
** The GDB JIT interface: the debugger puts a breakpoint on
** __jit_debug_register_code and reads the descriptor when it is hit.
*/
typedef struct jit_code_entry {
  struct jit_code_entry *next_entry, *prev_entry;
  const char *symfile_addr;
  uint64_t symfile_size;
} jit_code_entry;

struct jit_descriptor {
  uint32_t version, action_flag;
  jit_code_entry *relevant_entry, *first_entry;
};

LUA_API struct jit_descriptor __jit_debug_descriptor;
struct jit_descriptor __jit_debug_descriptor = {1, 0, NULL, NULL};

LUA_API void __jit_debug_register_code (void);
__attribute__((noinline)) void __jit_debug_register_code (void) {
  __asm__("");
}


/*
** A growable byte buffer.  A failed allocation makes every later write
** a no-op; the caller checks 'failed' once at the end.
*/
typedef struct Buf {
  unsigned char *data;
  size_t len, cap;
  int failed;
} Buf;

static void buf_put (Buf *b, const void *p, size_t n) {
  if (b->failed) return;
  if (b->len + n > b->cap) {
    size_t cap = b->cap ? b->cap : 4096;
    unsigned char *data;
    while (cap < b->len + n) cap *= 2;
    data = cast(unsigned char *, realloc(b->data, cap));
    if (data == NULL) {
      b->failed = 1;
      return;
    }
    b->data = data;
    b->cap = cap;
  }
  memcpy(b->data + b->len, p, n);
  b->len += n;
}

static void buf_u8 (Buf *b, unsigned v) { uint8_t x = (uint8_t)v; buf_put(b, &x, 1); }
static void buf_u16 (Buf *b, unsigned v) { uint16_t x = (uint16_t)v; buf_put(b, &x, 2); }
static void buf_u32 (Buf *b, uint32_t v) { buf_put(b, &v, 4); }
static void buf_u64 (Buf *b, uint64_t v) { buf_put(b, &v, 8); }
static void buf_buf (Buf *b, const Buf *src) { buf_put(b, src->data, src->len); }

static void buf_uleb (Buf *b, uint64_t v) {
  do {
    unsigned c = v & 0x7f;
    v >>= 7;
    buf_u8(b, v ? c | 0x80 : c);
  } while (v);
}

static void buf_sleb (Buf *b, int64_t v) {
  for (;;) {
    unsigned c = v & 0x7f;
    v >>= 7;  /* arithmetic shift */
    if ((v == 0 && !(c & 0x40)) || (v == -1 && (c & 0x40))) {
      buf_u8(b, c);
      return;
    }
    buf_u8(b, c | 0x80);
  }
}

static void buf_cstr (Buf *b, const char *s) {
  buf_put(b, s, strlen(s) + 1);
}

static void buf_patch_u32 (Buf *b, size_t at, uint32_t v) {
  if (!b->failed)
    memcpy(b->data + at, &v, 4);
}


/* DWARF line-number opcodes */
#define DW_LNS_copy		1
#define DW_LNS_advance_pc	2
#define DW_LNS_advance_line	3
#define DW_LNS_set_file		4
#define DW_LNE_end_sequence	1
#define DW_LNE_set_address	2


/*
** The sources named by one batch of functions, in line-table order.
** The strings are borrowed from live prototypes for the duration of one
** registerrange call.
*/
typedef struct Files {
  TString **names;
  size_t n, cap;
  Buf table;  /* the DWARF file_names entries so far */
} Files;


/*
** A source as a debugger wants it: the file name for "@file", else what
** Lua's own messages would show.
*/
static const char *sourcename (TString *source, char *buff) {
  if (source == NULL)
    return "?";
  else {
    size_t len;
    const char *s = getlstr(source, len);
    if (*s == '@')
      return s + 1;
    luaO_chunkid(buff, s, len);
    return buff;
  }
}


/* The 1-based line-table index of a source. */
static unsigned files_index (Files *f, TString *source) {
  char buff[LUA_IDSIZE];
  size_t i;
  for (i = f->n; i-- > 0; ) {  /* neighbours share a source */
    if (f->names[i] == source)
      return cast_uint(i + 1);
  }
  if (f->n == f->cap) {
    size_t cap = f->cap ? f->cap * 2 : 16;
    TString **names = cast(TString **, realloc(f->names, cap * sizeof(*names)));
    if (names == NULL) {
      f->table.failed = 1;
      return 0;
    }
    f->names = names;
    f->cap = cap;
  }
  f->names[f->n++] = source;
  buf_cstr(&f->table, sourcename(source, buff));
  buf_uleb(&f->table, 0);  /* directory */
  buf_uleb(&f->table, 0);  /* mtime */
  buf_uleb(&f->table, 0);  /* length */
  return cast_uint(f->n);
}


/*
** One line-table sequence: the rows of one function, whose first
** instruction has the PC 'start'.
*/
static void line_sequence (Buf *prog, const Proto *p, uintptr_t start,
                           unsigned file) {
  uintptr_t pc = start;
  int line = 1;  /* the state machine's initial line */
  int i;
  buf_u8(prog, 0);
  buf_uleb(prog, 9);
  buf_u8(prog, DW_LNE_set_address);
  buf_u64(prog, start);
  buf_u8(prog, DW_LNS_set_file);
  buf_uleb(prog, file);
  for (i = 0; i < p->sizecode; i++) {
    int here = luaG_getfuncline(p, i);
    uintptr_t at = start + cast_sizet(i) * sizeof(Instruction);
    if (here < 0)  /* no line information */
      break;
    if (i > 0 && here == line)
      continue;  /* continues the row before it */
    if (at != pc) {
      buf_u8(prog, DW_LNS_advance_pc);
      buf_uleb(prog, at - pc);
      pc = at;
    }
    if (here != line) {
      buf_u8(prog, DW_LNS_advance_line);
      buf_sleb(prog, cast(int64_t, here) - line);
      line = here;
    }
    buf_u8(prog, DW_LNS_copy);
  }
  buf_u8(prog, DW_LNS_advance_pc);
  buf_uleb(prog, start + cast_sizet(p->sizecode) * sizeof(Instruction) - pc);
  buf_u8(prog, 0);
  buf_uleb(prog, 1);
  buf_u8(prog, DW_LNE_end_sequence);
}


/* .debug_abbrev: 1 = compile unit, 2 = subprogram. */
static const unsigned char abbrevs[] = {
  1, 0x11 /* DW_TAG_compile_unit */, 1 /* has children */,
    0x25, 0x08,  /* DW_AT_producer, DW_FORM_string */
    0x13, 0x05,  /* DW_AT_language, DW_FORM_data2 */
    0x03, 0x08,  /* DW_AT_name, DW_FORM_string */
    0x10, 0x17,  /* DW_AT_stmt_list, DW_FORM_sec_offset */
    0x11, 0x01,  /* DW_AT_low_pc, DW_FORM_addr */
    0x12, 0x07,  /* DW_AT_high_pc, DW_FORM_data8 */
    0, 0,
  2, 0x2e /* DW_TAG_subprogram */, 0 /* no children */,
    0x03, 0x08,  /* DW_AT_name, DW_FORM_string */
    0x11, 0x01,  /* DW_AT_low_pc, DW_FORM_addr */
    0x12, 0x07,  /* DW_AT_high_pc, DW_FORM_data8 */
    0x3a, 0x0f,  /* DW_AT_decl_file, DW_FORM_udata */
    0x3b, 0x06,  /* DW_AT_decl_line, DW_FORM_data4 */
    0, 0,
  0,
};

/* DWARF has no code for Lua; this is the first of the user range. */
#define DW_LANG_lo_user		0x8000


/*
** An ELF image describing the PC range [low, high): one NOBITS .text
** section placed there, and the DWARF.  Returns NULL when out of memory.
*/
static char *build_image (uintptr_t low, uintptr_t high,
                          const Buf *subprograms, const Files *files,
                          const Buf *prog, size_t *size_out) {
  static const unsigned char standard_opcode_lengths[] =
    {0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1};
  static const char shstrtab[] =
    "\0.text\0.debug_abbrev\0.debug_info\0.debug_line\0.shstrtab";
  enum { N_TEXT = 1, N_ABBREV = 7, N_INFO = 21, N_LINE = 33, N_SHSTRTAB = 45 };
  enum { S_NULL, S_TEXT, S_ABBREV, S_INFO, S_LINE, S_SHSTRTAB, S_COUNT };
  static const char zeros[8];
  Buf info = {0}, line = {0}, image = {0};
  Elf64_Ehdr ehdr;
  Elf64_Shdr shdr[S_COUNT];
  size_t header_start, at, pad;
  int i, failed;

  buf_u32(&info, 0);  /* unit_length, patched */
  buf_u16(&info, 4);  /* DWARF version */
  buf_u32(&info, 0);  /* debug_abbrev_offset */
  buf_u8(&info, 8);  /* address_size */
  buf_uleb(&info, 1);
  buf_cstr(&info, LUA_RELEASE " (bytecode-keyed unwinding)");
  buf_u16(&info, DW_LANG_lo_user);
  buf_cstr(&info, "<lua bytecode>");
  buf_u32(&info, 0);  /* stmt_list */
  buf_u64(&info, low);
  buf_u64(&info, high - low);
  buf_buf(&info, subprograms);
  buf_u8(&info, 0);  /* end of children */
  buf_patch_u32(&info, 0, cast(uint32_t, info.len - 4));

  buf_u32(&line, 0);  /* unit_length, patched */
  buf_u16(&line, 4);  /* DWARF version */
  buf_u32(&line, 0);  /* header_length, patched */
  header_start = line.len;
  buf_u8(&line, 1);  /* minimum_instruction_length */
  buf_u8(&line, 1);  /* maximum_operations_per_instruction */
  buf_u8(&line, 1);  /* default_is_stmt */
  buf_u8(&line, cast_uint(-5));  /* line_base */
  buf_u8(&line, 14);  /* line_range */
  buf_u8(&line, 13);  /* opcode_base */
  buf_put(&line, standard_opcode_lengths, sizeof(standard_opcode_lengths));
  buf_u8(&line, 0);  /* no include directories */
  buf_buf(&line, &files->table);
  buf_u8(&line, 0);  /* end of file names */
  buf_patch_u32(&line, 6, cast(uint32_t, line.len - header_start));
  buf_buf(&line, prog);
  buf_patch_u32(&line, 0, cast(uint32_t, line.len - 4));

  memset(&ehdr, 0, sizeof(ehdr));
  ehdr.e_ident[EI_MAG0] = ELFMAG0;
  ehdr.e_ident[EI_MAG1] = ELFMAG1;
  ehdr.e_ident[EI_MAG2] = ELFMAG2;
  ehdr.e_ident[EI_MAG3] = ELFMAG3;
  ehdr.e_ident[EI_CLASS] = ELFCLASS64;
  ehdr.e_ident[EI_DATA] = ELFDATA2LSB;
  ehdr.e_ident[EI_VERSION] = EV_CURRENT;
  ehdr.e_type = ET_EXEC;
  ehdr.e_machine = EM_X86_64;
  ehdr.e_version = EV_CURRENT;
  ehdr.e_ehsize = sizeof(Elf64_Ehdr);
  ehdr.e_shentsize = sizeof(Elf64_Shdr);
  ehdr.e_shnum = S_COUNT;
  ehdr.e_shstrndx = S_SHSTRTAB;

  memset(shdr, 0, sizeof(shdr));
  shdr[S_TEXT].sh_name = N_TEXT;
  shdr[S_TEXT].sh_type = SHT_NOBITS;
  shdr[S_TEXT].sh_flags = SHF_ALLOC | SHF_EXECINSTR;
  shdr[S_TEXT].sh_addr = low;
  shdr[S_TEXT].sh_size = high - low;
  shdr[S_ABBREV].sh_name = N_ABBREV;
  shdr[S_ABBREV].sh_size = sizeof(abbrevs);
  shdr[S_INFO].sh_name = N_INFO;
  shdr[S_INFO].sh_size = info.len;
  shdr[S_LINE].sh_name = N_LINE;
  shdr[S_LINE].sh_size = line.len;
  shdr[S_SHSTRTAB].sh_name = N_SHSTRTAB;
  shdr[S_SHSTRTAB].sh_size = sizeof(shstrtab);
  at = sizeof(ehdr);
  shdr[S_TEXT].sh_offset = at;  /* occupies no file space */
  shdr[S_TEXT].sh_addralign = 1;
  for (i = S_ABBREV; i < S_COUNT; i++) {
    shdr[i].sh_type = (i == S_SHSTRTAB) ? SHT_STRTAB : SHT_PROGBITS;
    shdr[i].sh_addralign = 1;
    shdr[i].sh_offset = at;
    at += shdr[i].sh_size;
  }
  pad = (8 - at % 8) % 8;
  ehdr.e_shoff = at + pad;

  buf_put(&image, &ehdr, sizeof(ehdr));
  buf_put(&image, abbrevs, sizeof(abbrevs));
  buf_buf(&image, &info);
  buf_buf(&image, &line);
  buf_put(&image, shstrtab, sizeof(shstrtab));
  buf_put(&image, zeros, pad);
  buf_put(&image, shdr, sizeof(shdr));

  failed = info.failed || line.failed || image.failed;
  free(info.data);
  free(line.data);
  if (failed) {
    free(image.data);
    return NULL;
  }
  *size_out = image.len;
  return cast_charp(image.data);
}


/*
** The name a function is shown under: the one it was declared with,
** else what Lua's own tracebacks call it.
*/
static void buf_funcname (Buf *b, const Proto *p) {
  if (p->uname != NULL)
    buf_cstr(b, getstr(p->uname));
  else if (p->linedefined == 0)
    buf_cstr(b, "main chunk");
  else {
    char buff[LUA_IDSIZE];
    char name[LUA_IDSIZE + 40];
    const char *src = sourcename(p->source, buff);
    const char *base = strrchr(src, '/');
    snprintf(name, sizeof(name), "function <%s:%d>",
             base ? base + 1 : src, p->linedefined);
    buf_cstr(b, name);
  }
}


/*
** What the debugger has been told, as consecutive stretches of the
** arena, each described by one registered image (or by none, when
** nothing in it was alive).  A batch is as large as the arena grew
** between two calls of luaW_registernames.
*/
typedef struct NameBatch {
  size_t start, end;  /* arena offsets */
  jit_code_entry *entry;  /* NULL: nothing registered */
  int stale;  /* a slot in it has been reused since */
} NameBatch;

static NameBatch *batches;
static size_t nbatches, capbatches;
static int anystale;
static size_t namesupto;  /* arena bytes described so far */


/*
** The slot at this arena offset holds new code.  If the debugger was
** told a name for what used to be there, that description is withdrawn
** and remade at the next luaW_registernames.
*/
static void slotreused (size_t offset) {
  size_t lo = 0, hi = nbatches;
  if (offset >= namesupto)
    return;  /* never described: nothing to withdraw */
  while (lo < hi) {  /* the batches are contiguous and ascending */
    size_t mid = (lo + hi) / 2;
    if (offset < batches[mid].start)
      hi = mid;
    else if (offset >= batches[mid].end)
      lo = mid + 1;
    else {
      batches[mid].stale = 1;
      anystale = 1;
      return;
    }
  }
}


/*
** Describe the live functions in arena[start, end) to the debugger.
** Returns the registered entry, or NULL if there was nothing to
** describe or no memory to do it with.
*/
static jit_code_entry *registerrange (size_t start, size_t end) {
  Buf subprograms = {0}, prog = {0};
  Files files = {0};
  uintptr_t low = 0, high = 0;
  jit_code_entry *entry = NULL;
  Slot *s = cast(Slot *, luaW_arena + start);
  Slot *limit = cast(Slot *, luaW_arena + end);
  for (; s < limit; s = slotnext(s)) {
    const Proto *p = s->owner;
    uintptr_t pc;
    size_t nbytes;
    unsigned file;
    if (p == NULL)
      continue;  /* dead */
    pc = cast(uintptr_t, slotcode(s)) + ARENA_SIZE;
    nbytes = cast_sizet(p->sizecode) * sizeof(Instruction);
    if (low == 0)
      low = pc;
    high = pc + nbytes;
    file = files_index(&files, p->source);
    buf_uleb(&subprograms, 2);
    buf_funcname(&subprograms, p);
    buf_u64(&subprograms, pc);
    buf_u64(&subprograms, nbytes);
    buf_uleb(&subprograms, file);
    buf_u32(&subprograms, cast(uint32_t, p->linedefined));
    line_sequence(&prog, p, pc, file);
  }
  if (low != 0 && !subprograms.failed && !prog.failed && !files.table.failed) {
    size_t size;
    char *image = build_image(low, high, &subprograms, &files, &prog, &size);
    entry = image ? cast(jit_code_entry *, calloc(1, sizeof(*entry))) : NULL;
    if (entry != NULL) {
      entry->symfile_addr = image;
      entry->symfile_size = size;
      entry->next_entry = __jit_debug_descriptor.first_entry;
      if (entry->next_entry != NULL)
        entry->next_entry->prev_entry = entry;
      __jit_debug_descriptor.first_entry = entry;
      __jit_debug_descriptor.relevant_entry = entry;
      __jit_debug_descriptor.action_flag = 1;  /* JIT_REGISTER_FN */
      __jit_debug_register_code();
    }
    else
      free(image);
  }
  free(subprograms.data);
  free(prog.data);
  free(files.table.data);
  free(files.names);
  return entry;
}


/* Take back what registerrange gave the debugger. */
static void unregisterentry (jit_code_entry *entry) {
  if (entry->prev_entry != NULL)
    entry->prev_entry->next_entry = entry->next_entry;
  else
    __jit_debug_descriptor.first_entry = entry->next_entry;
  if (entry->next_entry != NULL)
    entry->next_entry->prev_entry = entry->prev_entry;
  __jit_debug_descriptor.relevant_entry = entry;
  __jit_debug_descriptor.action_flag = 2;  /* JIT_UNREGISTER_FN */
  __jit_debug_register_code();
  free(cast_voidp(entry->symfile_addr));
  free(entry);
}


/*
** Give the debugger a name and a line table for every function it has
** not been told about yet, and correct what it was told about slots
** that have changed hands.
*/
void luaW_registernames (void) {
  size_t used = arenaused;
  if (used == namesupto && !anystale)
    return;
  if (anystale) {
    size_t i;
    for (i = 0; i < nbatches; i++) {
      NameBatch *b = &batches[i];
      if (b->stale) {
        if (b->entry != NULL)
          unregisterentry(b->entry);
        b->entry = registerrange(b->start, b->end);
        b->stale = 0;
      }
    }
    anystale = 0;
  }
  if (used != namesupto) {
    if (nbatches == capbatches) {
      size_t cap = capbatches ? capbatches * 2 : 16;
      NameBatch *nb = cast(NameBatch *, realloc(batches, cap * sizeof(*nb)));
      if (nb != NULL) {
        batches = nb;
        capbatches = cap;
      }
    }
    if (nbatches < capbatches) {
      NameBatch *b = &batches[nbatches++];
      b->start = namesupto;
      b->end = used;
      b->stale = 0;
      b->entry = registerrange(namesupto, used);
      namesupto = used;
    }
    /* else: no memory for the bookkeeping; try again next time */
  }
}

/* }================================================================== */

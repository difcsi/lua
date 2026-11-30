/*
** lunwind.h
** Lua frames for a DWARF unwinder (bytecode-keyed unwinding; x86-64 ELF)
**
** A debugger stopped in native code that Lua called can be made to see
** the Lua functions that made the call, in place of the interpreter's C
** frames, by using positions in Lua bytecode as the keys of frame
** information.  The pieces:
**
**   lunwind.c   the code arena and its "shadow" (which gives every
**               instruction an address to serve as a PC), the frame
**               rules, the native-call transition, and the names and
**               line numbers given to the debugger
**   lparser.c, lundump.c, lfunc.c
**               a function's finished code moves into the arena
**   ldo.c       the outermost entry into a thread saves the context
**               needed to carry on unwinding in C (luaW_Context); and
**               ldo.c and lvm.c keep track of which thread is running
**               ('luaW_running') and of who entered it ('unwindfrom'),
**               which links the frames of coroutines to their resumers'
**
** The same scheme, for CPython, is in the pycallocs repository
** (docs/bytecode-unwind-poc).
*/

#ifndef lunwind_h
#define lunwind_h

#include "lobject.h"


/*
** What a debugger needs to carry on in a C frame once a thread's Lua
** frames are exhausted: a PC in the function that entered the thread and
** the registers its frame information is expressed in.  Saved like a
** jmp_buf, so nothing depends on how the compiler laid that frame out.
*/
typedef struct luaW_Context {
  void *pc, *rsp, *rbp, *rbx, *r12, *r13, *r14, *r15;
} luaW_Context;

#define luaW_capture(ctx) \
  __asm__ volatile( \
    "leaq 1f(%%rip), %%rax\n" \
    "movq %%rax, 0(%0)\n" \
    "1:\n" \
    "movq %%rsp, 8(%0)\n" \
    "movq %%rbp, 16(%0)\n" \
    "movq %%rbx, 24(%0)\n" \
    "movq %%r12, 32(%0)\n" \
    "movq %%r13, 40(%0)\n" \
    "movq %%r14, 48(%0)\n" \
    "movq %%r15, 56(%0)\n" \
    : : "r"(ctx) : "rax", "memory")


/*
** The thread whose interpreter loop is the innermost one live on this OS
** thread's C stack, or NULL.  'luaV_execute' sets it on entry; whoever
** may have run another thread's loop puts back what was there ('ccall',
** 'luaD_rawrunprotected').  When a thread is entered from C, the value
** it finds here is recorded in its 'unwindfrom': the thread, if any,
** whose Lua frames lie below its own on the C stack.
**
** It is for frame rules that describe 'luaV_execute' itself as a
** transition into the Lua frames: they have nothing to go on but the
** thread (evalframes.py in the pycallocs repository,
** docs/bytecode-unwind-poc).
*/
LUAI_DDEC(__thread lua_State *luaW_running;)


/*
** Give the debugger a name and a line table for every function it has
** not been told about yet.  Called on entry to the interpreter loop and
** by 'lua_callnative'.
*/
LUAI_FUNC void luaW_registernames (void);


/*
** Move the finished code of 'f' into the arena.  'owned' tells whether
** the array it has now was allocated for it (and is to be freed) or
** belongs to a fixed buffer.  When the arena is full the code stays
** where it is.
*/
LUAI_FUNC void luaW_adoptcode (lua_State *L, Proto *f, int owned);

/*
** Give back the code of a dying 'f' if it lives in the arena; returns
** whether it did.
*/
LUAI_FUNC int luaW_freecode (Proto *f);


/*
** Calls thunk(env).  While that call is in progress a debugger unwinding
** out of it sees the Lua function that called the running C function as
** the caller, in place of the interpreter's C frames.  To be called from
** a C function called by Lua.  Foreign-function layers look it up by
** name (dlsym), so as to work with a Lua lacking it too.
*/
LUA_API void (lua_callnative) (lua_State *L, void (*thunk) (void *),
                               void *env);

#endif

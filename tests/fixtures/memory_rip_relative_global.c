/*
 * Deterministic x86-64 ELF fixture for RIP-relative global memory analysis.
 * Tests compile and statically inspect this program; they never execute it.
 */
volatile unsigned long morrow_global_cell = 0;

__attribute__((noinline))
unsigned long touch_global(void) {
    morrow_global_cell = 0x12345678UL;
    return morrow_global_cell;
}

int main(void) {
    return (int)touch_global();
}

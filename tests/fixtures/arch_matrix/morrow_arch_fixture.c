/* One source compiled for multiple target triples to prevent split leakage. */
int morrow_arch_fixture(int value) { return value + 42; }

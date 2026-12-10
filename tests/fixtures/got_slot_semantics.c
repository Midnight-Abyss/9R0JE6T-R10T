#include <stdio.h>

extern char **environ;

int main(int argc, char **argv) {
    puts("morrow-got-slot");
    return environ == 0 || argc == 0 || argv == 0;
}

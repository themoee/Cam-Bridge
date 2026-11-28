#include <stdio.h>
#include <string.h>
#include <intrin.h>

/* cpuid.c - prints what VM-detection software sees at the CPU level:
   the base vendor, the hypervisor-present bit, and (the big one) the
   hypervisor VENDOR STRING. On EC2 Nitro this reads KVMKVMKVM - a perfect
   VM tell no user-mode disguise can hide. On a normal laptop with Hyper-V or
   core isolation it reads "Microsoft Hv" (harmless - extremely common).
   Build: gcc -o cpuid.exe cpuid.c */

int main(void)
{
    int regs[4];
    char v[13];

    __cpuid(regs, 0);
    memcpy(v, &regs[1], 4); memcpy(v + 4, &regs[3], 4); memcpy(v + 8, &regs[2], 4); v[12] = 0;
    printf("CPU vendor         : %s\n", v);

    __cpuid(regs, 1);
    printf("hypervisor bit     : %s (CPUID.1:ECX bit 31)\n",
           (regs[2] & (1 << 31)) ? "SET" : "clear");

    __cpuid(regs, 0x40000000);
    if (regs[0] == 0x40000000) {
        printf("hypervisor vendor  : (none - bare metal)\n");
    } else {
        memcpy(v, &regs[1], 4); memcpy(v + 4, &regs[2], 4); memcpy(v + 8, &regs[3], 4); v[12] = 0;
        printf("hypervisor vendor  : %s\n", v);
    }
    return 0;
}
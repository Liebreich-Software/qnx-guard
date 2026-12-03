/* Vulnerable Automotive Sensor Gateway Resource Manager (QNX 8.0 C sample) */
#include <stdio.h>
#include <string.h>

/* Simulated QNX API stubs for cross-host educational & static audit fixture */
int main(int argc, char **argv) {
    char can_frame[64];
    /* BUG: Unbounded strcpy exposes stack overflow */
    if (argc > 1) {
        strcpy(can_frame, argv[1]);
    }
    /* BUG: Requests full hardware I/O privileges */
    /* ThreadCtl(_NTO_TCTL_IO, 0); */
    ThreadCtl(_NTO_TCTL_IO, 0);

    /* BUG: Programmatic root ability manipulation without PROCMGR_AOP_LOCK */
    procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_AOP_ALLOW | PROCMGR_AID_MEM_PHYS, PROCMGR_AID_EOL);

    /* BUG: Attaches resource manager directly to root namespace '/' */
    resmgr_attach(dpp, &resmgr_attr, "/", _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr);

    /* BUG: Executable MMIO device mapping (W^X violation) */
    mmap_device_memory(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, 0, 0x12000000);

    /* BUG: Legacy QNX 7.1 APS call removed in QNX OS 8.0 */
    SchedCtl(SCHED_APS_JOIN_PARTITION, &join_parms, sizeof(join_parms));
    printf("frame=%s\n", can_frame);
    return 0;
}

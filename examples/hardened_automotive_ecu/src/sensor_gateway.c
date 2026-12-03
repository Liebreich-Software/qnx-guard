/* Hardened Automotive Sensor Gateway (QNX OS 8.0 Least-Privilege C sample) */
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char can_frame[64];
    /* Bounds-checked copy prevents stack buffer overflow */
    if (argc > 1) {
        snprintf(can_frame, sizeof(can_frame), "%s", argv[1]);
    } else {
        snprintf(can_frame, sizeof(can_frame), "IDLE");
    }

    /* Privileges are assigned statically via ecu.secpol (sensor_gw_t) and locked at launch.
     * Resource manager attaches strictly under /dev/sensor/can0 with W^X device mapping:
     *   resmgr_attach(dpp, &resmgr_attr, "/dev/sensor/can0", ...);
     *   mmap_device_memory(NULL, 4096, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, 0x12000000);
     */
    printf("sensor_gw hardened frame=%s\n", can_frame);
    return 0;
}

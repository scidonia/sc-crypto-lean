int __wrap_RAND_bytes(unsigned char *buf, int num) {
    for (int i = 0; i < num; ++i) {
        buf[i] = (unsigned char)(((unsigned int)i * 7u + 0x3cu) & 0xffu);
    }
    return 1;
}

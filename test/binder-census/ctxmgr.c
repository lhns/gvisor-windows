// Minimal binder context manager for the driver-interface test: it becomes
// handle 0, answers every two-way transaction with an empty reply and acks
// reference counts. libbinder-free so it builds statically against glibc.
#include <fcntl.h>
#include <linux/android/binder.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

static int fd;

static int write_cmds(const void *buf, size_t len) {
	struct binder_write_read bwr = {.write_buffer = (uintptr_t)buf, .write_size = len};
	return ioctl(fd, BINDER_WRITE_READ, &bwr);
}

int main(int argc, char **argv) {
	const char *dev = argc > 1 ? argv[1] : "/dev/binder";
	fd = open(dev, O_RDWR | O_CLOEXEC);
	if (fd < 0) { perror("open"); return 1; }
	if (mmap(NULL, 128 * 1024, PROT_READ, MAP_PRIVATE, fd, 0) == MAP_FAILED) { perror("mmap"); return 1; }
	struct flat_binder_object obj = {.flags = FLAT_BINDER_FLAG_ACCEPTS_FDS};
	int zero = 0;
	if (ioctl(fd, BINDER_SET_CONTEXT_MGR_EXT, &obj) < 0 && ioctl(fd, BINDER_SET_CONTEXT_MGR, &zero) < 0) {
		perror("BINDER_SET_CONTEXT_MGR");
		return 1;
	}
	uint32_t enter = BC_ENTER_LOOPER;
	if (write_cmds(&enter, sizeof(enter)) < 0) { perror("BC_ENTER_LOOPER"); return 1; }
	printf("ready\n");
	fflush(stdout);
	for (;;) {
		uint32_t rbuf[512];
		struct binder_write_read bwr = {.read_buffer = (uintptr_t)rbuf, .read_size = sizeof(rbuf)};
		if (ioctl(fd, BINDER_WRITE_READ, &bwr) < 0) { perror("read"); return 1; }
		char *p = (char *)rbuf, *end = p + bwr.read_consumed;
		while (p + 4 <= end) {
			uint32_t cmd = *(uint32_t *)p;
			p += 4;
			char *arg = p;
			p += _IOC_SIZE(cmd);
			switch (cmd) {
			case BR_INCREFS:
			case BR_ACQUIRE: {
				struct { uint32_t c; struct binder_ptr_cookie pc; } __attribute__((packed)) a;
				a.c = cmd == BR_INCREFS ? BC_INCREFS_DONE : BC_ACQUIRE_DONE;
				memcpy(&a.pc, arg, sizeof(a.pc));
				write_cmds(&a, sizeof(a));
				break;
			}
			case BR_TRANSACTION: {
				struct binder_transaction_data txn;
				memcpy(&txn, arg, sizeof(txn));
				fprintf(stderr, "ctxmgr: txn code=%#x flags=%#x from pid %d\n", txn.code, txn.flags, txn.sender_pid);
				struct { uint32_t c0; binder_uintptr_t buf; uint32_t c1; struct binder_transaction_data r; } __attribute__((packed)) a;
				memset(&a, 0, sizeof(a));
				a.c0 = BC_FREE_BUFFER;
				a.buf = txn.data.ptr.buffer;
				a.c1 = BC_REPLY;
				write_cmds(&a, (txn.flags & TF_ONE_WAY) ? 12 : sizeof(a));
				break;
			}
			case BR_DEAD_BINDER: {
				struct { uint32_t c; binder_uintptr_t cookie; } __attribute__((packed)) a = {BC_DEAD_BINDER_DONE, *(binder_uintptr_t *)arg};
				write_cmds(&a, sizeof(a));
				break;
			}
			default:
				break;
			}
		}
	}
}

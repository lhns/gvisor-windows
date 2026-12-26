// Prints the errno of mount("binder", argv[1], "binder"): the gate wants ENODEV
// (19) from a sandbox run without --binder.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>

int main(int argc, char **argv) {
	if (argc < 2) return 2;
	int r = mount("binder", argv[1], "binder", 0, NULL);
	printf("mount binder: ret=%d errno=%d (%s)\n", r, r ? errno : 0, r ? strerror(errno) : "ok");
	return r == -1 && errno == ENODEV ? 0 : 1;
}

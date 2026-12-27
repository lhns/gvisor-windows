// SO_PEERCRED / SCM_CREDENTIALS on connection-oriented unix sockets.
// Linux: net/unix/af_unix.c unix_stream_connect serves SOCK_STREAM and
// SOCK_SEQPACKET alike. The accepted socket reports the connecting process's
// pid/uid/gid as of connect(); the connecting socket reports the listener's as
// of listen(). socketpair() sides both report the creator. With SO_PASSCRED a
// received message carries the sender's credentials.
// Regression: logd reads its own creds from logdr clients under runsc.
#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "parity.h"

#define SRV_UID 2000
#define SRV_GID 2001
#define CLI_UID 1036
#define CLI_GID 1037

struct report {
  struct ucred self;  // what the process is
  struct ucred peer;  // what SO_PEERCRED said
  int err;
};

static void drop(uid_t u, gid_t g) {
  if (setgroups(0, NULL) < 0 || setresgid(g, g, g) < 0 || setresuid(u, u, u) < 0) _exit(3);
}

static int peercred(int fd, struct ucred* c) {
  socklen_t l = sizeof(*c);
  return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, c, &l);
}

static void server(int type, const char* path, int wfd) {
  drop(SRV_UID, SRV_GID);
  struct report r = {{getpid(), getuid(), getgid()}, {0}, 0};
  int s = socket(AF_UNIX, type, 0);
  struct sockaddr_un a = {AF_UNIX};
  strcpy(a.sun_path, path);
  if (s < 0 || bind(s, (void*)&a, sizeof(a)) < 0 || listen(s, 1) < 0) _exit(4);
  chmod(path, 0777);
  // Signal readiness through the file's existence plus listen; the client retries.
  int c = accept(s, NULL, NULL);
  if (c < 0 || peercred(c, &r.peer) < 0) r.err = errno ? errno : -1;
  write(wfd, &r, sizeof(r));
  char b;
  read(c, &b, 1);  // keep the connection open until the client is done
  _exit(0);
}

static void client(int type, const char* path, int wfd, int done) {
  drop(CLI_UID, CLI_GID);
  struct report r = {{getpid(), getuid(), getgid()}, {0}, 0};
  int s = socket(AF_UNIX, type, 0);
  struct sockaddr_un a = {AF_UNIX};
  strcpy(a.sun_path, path);
  int ok = -1;
  for (int i = 0; i < 200 && ok < 0; i++) {
    ok = connect(s, (void*)&a, sizeof(a));
    if (ok < 0) usleep(20000);
  }
  if (ok < 0 || peercred(s, &r.peer) < 0) r.err = errno ? errno : -1;
  write(wfd, &r, sizeof(r));
  char b;
  read(done, &b, 1);
  _exit(0);
}

static void connect_case(int type, const char* name) {
  char path[64];
  snprintf(path, sizeof(path), "/tmp/peercred_%s_%d", name, getpid());
  unlink(path);
  int sp[2], cp[2], done[2];
  CHECK_OK(pipe(sp));
  CHECK_OK(pipe(cp));
  CHECK_OK(pipe(done));
  pid_t sv = fork();
  if (sv == 0) server(type, path, sp[1]);
  pid_t cl = fork();
  if (cl == 0) client(type, path, cp[1], done[0]);
  struct report rs = {0}, rc = {0};
  CHECK(read(sp[0], &rs, sizeof(rs)) == sizeof(rs), "%s: server report", name);
  CHECK(read(cp[0], &rc, sizeof(rc)) == sizeof(rc), "%s: client report", name);
  CHECK(rs.err == 0 && rc.err == 0, "%s: errors srv %d cli %d", name, rs.err, rc.err);
  printf("%s: accepted fd sees pid %d uid %d gid %d (client is %d/%d/%d)\n", name, rs.peer.pid,
         rs.peer.uid, rs.peer.gid, rc.self.pid, rc.self.uid, rc.self.gid);
  printf("%s: connecting fd sees pid %d uid %d gid %d (server is %d/%d/%d)\n", name, rc.peer.pid,
         rc.peer.uid, rc.peer.gid, rs.self.pid, rs.self.uid, rs.self.gid);
  CHECK(rs.peer.pid == rc.self.pid && rs.peer.uid == CLI_UID && rs.peer.gid == CLI_GID,
        "%s: accepted fd should see the client", name);
  CHECK(rc.peer.pid == rs.self.pid && rc.peer.uid == SRV_UID && rc.peer.gid == SRV_GID,
        "%s: connecting fd should see the listener", name);
  write(done[1], "x", 1);
  close(sp[1]);
  waitpid(cl, NULL, 0);
  kill(sv, 9);  // the server blocks on read of its end; closing happens at exit
  waitpid(sv, NULL, 0);
  unlink(path);
}

static void pair_case(int type, const char* name) {
  int sv[2];
  CHECK_OK(socketpair(AF_UNIX, type, 0, sv));
  for (int i = 0; i < 2; i++) {
    struct ucred c = {0};
    CHECK_OK(peercred(sv[i], &c));
    CHECK(c.pid == getpid() && c.uid == 0 && c.gid == 0, "%s: pair side %d sees %d/%d/%d", name, i,
          c.pid, c.uid, c.gid);
  }
}

// SO_PASSCRED receiver gets the sender's credentials.
static void passcred_case(int type, const char* name) {
  int sv[2];
  CHECK_OK(socketpair(AF_UNIX, type, 0, sv));
  int one = 1;
  CHECK_OK(setsockopt(sv[0], SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)));
  pid_t p = fork();
  if (p == 0) {
    drop(CLI_UID, CLI_GID);
    write(sv[1], "hi", 2);
    _exit(0);
  }
  waitpid(p, NULL, 0);
  char buf[8], cbuf[CMSG_SPACE(sizeof(struct ucred))] = {0};
  struct iovec iov = {buf, sizeof(buf)};
  struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = cbuf,
                     .msg_controllen = sizeof(cbuf)};
  ssize_t n = recvmsg(sv[0], &m, 0);
  CHECK(n == 2, "%s: recvmsg %zd errno %d", name, n, errno);
  struct cmsghdr* c = CMSG_FIRSTHDR(&m);
  CHECK(c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS, "%s: no SCM_CREDENTIALS", name);
  if (c && c->cmsg_type == SCM_CREDENTIALS) {
    struct ucred u;
    memcpy(&u, CMSG_DATA(c), sizeof(u));
    printf("%s: scm creds pid %d uid %d gid %d\n", name, u.pid, u.uid, u.gid);
    CHECK(u.pid == p && u.uid == CLI_UID && u.gid == CLI_GID, "%s: wrong scm creds", name);
  }
}

int main(void) {
  connect_case(SOCK_STREAM, "stream");
  connect_case(SOCK_SEQPACKET, "seqpacket");
  pair_case(SOCK_STREAM, "pair-stream");
  pair_case(SOCK_SEQPACKET, "pair-seqpacket");
  passcred_case(SOCK_STREAM, "scm-stream");
  passcred_case(SOCK_SEQPACKET, "scm-seqpacket");
  PARITY_DONE();
}

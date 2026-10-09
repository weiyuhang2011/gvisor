// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Landlock ABI v3 tests that complement landlock_v3.cc: TRUNCATE rights of
// message queues, pseudoterminal peers and transferred FDs, the FD limit taking
// precedence over Landlock denials, and the order of TRUNCATE denials relative
// to other errors.

#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/prctl.h>
#include <mqueue.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <string>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/syscalls/linux/landlock_util.h"
#include "test/util/capability_util.h"
#include "test/util/cleanup.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/logging.h"
#include "test/util/multiprocess_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"

namespace gvisor {
namespace testing {

namespace {

// A queue's optional TRUNCATE right is saved at mq_open(), even though its
// required READ_FILE/WRITE_FILE rights are not handled by this domain.
TEST(LandlockV3ExtraTest, MqOpenSavesOptionalTruncateAccess) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);
  const TempPath allowed = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string name = "/landlock_mq_truncate_" + std::to_string(getpid());
  mq_attr attr = {};
  attr.mq_maxmsg = 1;
  attr.mq_msgsize = 1;
  const mqd_t queue =
      mq_open(name.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600, &attr);
  ASSERT_GE(queue, 0);
  auto cleanup = Cleanup([&] {
    EXPECT_THAT(mq_close(queue), SyscallSucceeds());
    EXPECT_THAT(mq_unlink(name.c_str()), SyscallSucceeds());
  });

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_TRUNCATE, allowed.path(),
                  LANDLOCK_ACCESS_FS_TRUNCATE);
    const mqd_t opened = mq_open(name.c_str(), O_RDWR);
    if (opened < 0) _exit(kOther);
    int rc = ftruncate(opened, 0);
    int error = errno;
    mq_close(opened);
    if (rc != -1 || error != EACCES) _exit(kOther);
    // A descriptor opened before restriction retains its original rights.
    rc = ftruncate(queue, 0);
    error = errno;
    _exit((IsRunningOnGvisor() ? rc == -1 && error == EPERM : rc == 0)
              ? kAllowed
              : kOther);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;

  status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_MAKE_DIR, allowed.path(),
                  LANDLOCK_ACCESS_FS_MAKE_DIR);
    const mqd_t opened = mq_open(name.c_str(), O_RDWR);
    if (opened < 0) _exit(kOther);
    const int rc = ftruncate(opened, 0);
    const int error = errno;
    mq_close(opened);
    // Keep gVisor's historical queue SetStat EPERM when TRUNCATE is unhandled.
    _exit((IsRunningOnGvisor() ? rc == -1 && error == EPERM : rc == 0)
              ? kAllowed
              : kOther);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

TEST(LandlockV3ExtraTest, MqTruncateRuleOnMountRootAllowsOpenTimeAccess) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  const TempPath mountpoint = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_THAT(mount("mqueue", mountpoint.path().c_str(), "mqueue", 0, nullptr),
              SyscallSucceeds());
  auto unmount = Cleanup([&] {
    EXPECT_THAT(umount(mountpoint.path().c_str()), SyscallSucceeds());
  });
  const std::string name =
      "/landlock_mq_truncate_allowed_" + std::to_string(getpid());
  mq_attr attr = {};
  attr.mq_maxmsg = 1;
  attr.mq_msgsize = 1;
  const mqd_t queue =
      mq_open(name.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600, &attr);
  ASSERT_GE(queue, 0);
  auto cleanup = Cleanup([&] {
    EXPECT_THAT(mq_close(queue), SyscallSucceeds());
    EXPECT_THAT(mq_unlink(name.c_str()), SyscallSucceeds());
  });
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_TRUNCATE, mountpoint.path(),
                  LANDLOCK_ACCESS_FS_TRUNCATE);
    const mqd_t opened = mq_open(name.c_str(), O_RDWR);
    if (opened < 0) _exit(kOther);
    const int rc = ftruncate(opened, 0);
    const int error = errno;
    mq_close(opened);
    _exit((IsRunningOnGvisor() ? rc == -1 && error == EPERM : rc == 0)
              ? kAllowed
              : kOther);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

TEST(LandlockV3ExtraTest, MqExclusiveExistingQueuePrecedesLandlock) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);
  const TempPath allowed = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string name = "/landlock_mq_exclusive_" + std::to_string(getpid());
  mq_attr attr = {};
  attr.mq_maxmsg = 1;
  attr.mq_msgsize = 1;
  const mqd_t queue =
      mq_open(name.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600, &attr);
  ASSERT_GE(queue, 0);
  auto cleanup = Cleanup([&] {
    EXPECT_THAT(mq_close(queue), SyscallSucceeds());
    EXPECT_THAT(mq_unlink(name.c_str()), SyscallSucceeds());
  });
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_WRITE_FILE, allowed.path(),
                  LANDLOCK_ACCESS_FS_WRITE_FILE);
    if (mq_open(name.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600, &attr) != -1 ||
        errno != EEXIST) {
      _exit(kOther);
    }
    if (mq_open(name.c_str(), O_RDWR) != -1 || errno != EACCES) {
      _exit(kOther);
    }
    const mqd_t read_only = mq_open(name.c_str(), O_RDONLY);
    if (read_only < 0) _exit(kOther);
    mq_close(read_only);
    _exit(kAllowed);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

TEST(LandlockV3ExtraTest, MqFdLimitPrecedesLandlockAndFailuresReleaseReservation) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);
  const TempPath allowed = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string name = "/landlock_mq_fdlimit_" + std::to_string(getpid());
  mq_attr attr = {};
  attr.mq_maxmsg = 1;
  attr.mq_msgsize = 1;
  const mqd_t queue =
      mq_open(name.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600, &attr);
  ASSERT_GE(queue, 0);
  auto cleanup = Cleanup([&] {
    EXPECT_THAT(mq_close(queue), SyscallSucceeds());
    EXPECT_THAT(mq_unlink(name.c_str()), SyscallSucceeds());
  });
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_WRITE_FILE, allowed.path(),
                  LANDLOCK_ACCESS_FS_WRITE_FILE);
    const int slot = dup(queue);
    if (slot < 0 || close(slot) != 0) _exit(kOther);
    rlimit limit = {};
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) _exit(kOther);
    limit.rlim_cur = slot;
    if (setrlimit(RLIMIT_NOFILE, &limit) != 0) _exit(kOther);
    if (mq_open(name.c_str(), O_RDWR) != -1 || errno != EMFILE) {
      _exit(kOther);
    }
    limit.rlim_cur = slot + 1;
    if (setrlimit(RLIMIT_NOFILE, &limit) != 0) _exit(kOther);
    for (int i = 0; i < 3; ++i) {
      if (mq_open(name.c_str(), O_RDWR) != -1 || errno != EACCES) {
        _exit(kOther);
      }
      if (mq_open(name.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600, &attr) != -1 ||
          errno != EEXIST) {
        _exit(kOther);
      }
    }
    const mqd_t read_only = mq_open(name.c_str(), O_RDONLY | O_CLOEXEC);
    if (read_only != slot || !(fcntl(read_only, F_GETFD) & FD_CLOEXEC)) {
      _exit(kOther);
    }
    mq_close(read_only);
    const int reused = dup(queue);
    if (reused >= 0) close(reused);
    _exit(reused == slot ? kAllowed : kOther);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

TEST(LandlockV3ExtraTest, PtpeerOPathBypassesLandlockFileOpen) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);
  const TempPath allowed = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const int master = posix_openpt(O_RDWR | O_NOCTTY);
  ASSERT_GE(master, 0);
  auto cleanup =
      Cleanup([&] { EXPECT_THAT(close(master), SyscallSucceeds()); });
  ASSERT_THAT(grantpt(master), SyscallSucceeds());
  ASSERT_THAT(unlockpt(master), SyscallSucceeds());
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
                  allowed.path(),
                  LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE);
    if (ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY) != -1 ||
        errno != EACCES) {
      _exit(kOther);
    }
    const int peer = ioctl(master, TIOCGPTPEER, O_PATH | O_RDWR | O_CLOEXEC);
    if (peer < 0 || !(fcntl(peer, F_GETFD) & FD_CLOEXEC)) _exit(kOther);
    close(peer);
    _exit(kAllowed);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

TEST(LandlockV3ExtraTest, PtpeerFdLimitPrecedesLandlockAndReleasesReservation) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);
  const TempPath allowed = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const int master = posix_openpt(O_RDWR | O_NOCTTY);
  ASSERT_GE(master, 0);
  auto cleanup =
      Cleanup([&] { EXPECT_THAT(close(master), SyscallSucceeds()); });
  ASSERT_THAT(grantpt(master), SyscallSucceeds());
  ASSERT_THAT(unlockpt(master), SyscallSucceeds());
  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
                  allowed.path(),
                  LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE);
    const int slot = dup(master);
    if (slot < 0 || close(slot) != 0) _exit(kOther);
    rlimit limit = {};
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0) _exit(kOther);
    limit.rlim_cur = slot;
    if (setrlimit(RLIMIT_NOFILE, &limit) != 0) _exit(kOther);
    if (ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY) != -1 ||
        errno != EMFILE) {
      _exit(kOther);
    }
    limit.rlim_cur = slot + 1;
    if (setrlimit(RLIMIT_NOFILE, &limit) != 0) _exit(kOther);
    for (int i = 0; i < 3; ++i) {
      if (ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY) != -1 ||
          errno != EACCES) {
        _exit(kOther);
      }
    }
    const int peer = ioctl(master, TIOCGPTPEER, O_PATH | O_CLOEXEC);
    if (peer != slot || !(fcntl(peer, F_GETFD) & FD_CLOEXEC)) _exit(kOther);
    close(peer);
    const int reused = dup(master);
    if (reused >= 0) close(reused);
    _exit(reused == slot ? kAllowed : kOther);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

TEST(LandlockV3ExtraTest, TruncateOutsideAllowedTreeDenied) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath root = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath allowed_dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(root.path()));
  const TempPath outside = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(root.path(), "content", 0600));
  const std::string allowed = allowed_dir.path();
  static std::string target;
  target = outside.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_TRUNCATE, allowed,
                  LANDLOCK_ACCESS_FS_TRUNCATE);
    _exit(ClassifyFs(truncate(target.c_str(), 0)));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
      << "exit status " << status;
}

TEST(LandlockV3ExtraTest, TruncateInsideAllowedTreeAllowed) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath allowed_dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath inside = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(allowed_dir.path(), "content", 0600));
  const std::string allowed = allowed_dir.path();
  static std::string target;
  target = inside.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_TRUNCATE, allowed,
                  LANDLOCK_ACCESS_FS_TRUNCATE);
    _exit(ClassifyFs(truncate(target.c_str(), 0)));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

// ftruncate(2) is authorized by the rights granted when the file was opened,
// not by the caller's current domain: a file opened (writable, without
// O_TRUNC) after restricting must still reject truncation.
TEST(LandlockV3ExtraTest, FtruncateDeniedWhenOpenedAfterRestrict) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(dir.path(), "content", 0600));
  static std::string target;
  target = file.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicyDenyingAll(LANDLOCK_ACCESS_FS_TRUNCATE);
    int fd = open(target.c_str(), O_WRONLY);
    if (fd < 0) {
      _exit(kSetup);
    }
    MaybeSave();
    ChildResult result = ClassifyFs(ftruncate(fd, 0));
    if (result == kDenied) {
      // The denial must leave the file intact.
      struct stat st;
      if (fstat(fd, &st) != 0 || st.st_size != 7) {
        result = kOther;
      }
    }
    close(fd);
    _exit(result);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
      << "exit status " << status;
  std::string contents;
  ASSERT_NO_ERRNO(GetContents(target, &contents));
  EXPECT_EQ(contents, "content");
}

// A file opened before the task restricted itself keeps the truncation right
// recorded at open time.
TEST(LandlockV3ExtraTest, FtruncateAllowedWithPreExistingFd) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(dir.path(), "content", 0600));
  static std::string target;
  target = file.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    int fd = open(target.c_str(), O_WRONLY);
    if (fd < 0) {
      _exit(kSetup);
    }
    ApplyFsPolicyDenyingAll(LANDLOCK_ACCESS_FS_TRUNCATE);
    ChildResult result = ClassifyFs(ftruncate(fd, 0));
    close(fd);
    _exit(result);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

// Linux's do_open() clears O_TRUNC for a newly created file
// (FMODE_CREATED), so opening a new file with O_CREAT|O_TRUNC does not
// require the TRUNCATE right. The right is not granted to the resulting
// file description either, so a subsequent ftruncate() is denied.
TEST(LandlockV3ExtraTest, CreatTruncOfNewFileAllowedButFtruncateDenied) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  static std::string target;
  static std::string parent;
  target = JoinPath(dir.path(), "newfile");
  parent = dir.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_TRUNCATE | LANDLOCK_ACCESS_FS_MAKE_REG |
                      LANDLOCK_ACCESS_FS_WRITE_FILE,
                  parent,
                  LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_WRITE_FILE);
    int fd = open(target.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
      _exit(kOther);
    }
    struct stat st;
    TEST_PCHECK(fstat(fd, &st) == 0);
    TEST_CHECK(S_ISREG(st.st_mode) && st.st_size == 0);
    TEST_PCHECK(stat(target.c_str(), &st) == 0);
    TEST_CHECK(S_ISREG(st.st_mode) && st.st_size == 0);
    MaybeSave();
    // The open-time rights recorded on the file description exclude
    // TRUNCATE, so truncation through it is denied, as on Linux.
    ChildResult result = ClassifyFs(ftruncate(fd, 1));
    TEST_PCHECK(fstat(fd, &st) == 0);
    TEST_CHECK(st.st_size == 0);
    close(fd);
    _exit(result);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
      << "exit status " << status;
  struct stat st;
  ASSERT_THAT(stat(target.c_str(), &st), SyscallSucceeds());
  EXPECT_TRUE(S_ISREG(st.st_mode));
  EXPECT_EQ(st.st_size, 0);
}

// vfs_truncate() calls security_path_truncate() before do_truncate() checks
// RLIMIT_FSIZE, so a Landlock denial returns EACCES without SIGXFSZ.
TEST(LandlockV3ExtraTest, DeniedTruncateTakesPrecedenceOverRLimit) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "content", 0600));

  const int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicyDenyingAll(LANDLOCK_ACCESS_FS_TRUNCATE);

    const struct rlimit limit = {1, 1};
    if (setrlimit(RLIMIT_FSIZE, &limit) != 0) {
      _exit(kSetup);
    }

    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGXFSZ);
    if (sigprocmask(SIG_BLOCK, &set, nullptr) != 0) {
      _exit(kSetup);
    }
    if (truncate(file.path().c_str(), 2) != -1 || errno != EACCES) {
      _exit(kOther);
    }

    sigset_t pending;
    if (sigpending(&pending) != 0) {
      _exit(kSetup);
    }
    _exit(sigismember(&pending, SIGXFSZ) ? kOther : kAllowed);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

// Linux's do_sys_ftruncate() rejects non-regular files with EINVAL before
// security_file_truncate(), so EINVAL outranks Landlock's EACCES.
TEST(LandlockV3ExtraTest, FtruncateCharacterDeviceReportsEinvalNotEacces) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicyDenyingAll(LANDLOCK_ACCESS_FS_TRUNCATE);
    int fd = open("/dev/null", O_RDWR);
    if (fd < 0) {
      _exit(kSetup);
    }
    MaybeSave();
    errno = 0;
    int rc = ftruncate(fd, 0);
    int err = errno;
    close(fd);
    _exit(rc < 0 && err == EINVAL ? kAllowed : kOther);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

// O_TRUNC does not truncate a FIFO, so opening one with O_TRUNC does not
// require the TRUNCATE right either.
TEST(LandlockV3ExtraTest, FifoOpenTruncAllowed) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const std::string fifo = JoinPath(dir.path(), "fifo");
  ASSERT_THAT(mkfifo(fifo.c_str(), 0600), SyscallSucceeds());
  static std::string target;
  static std::string parent;
  target = fifo;
  parent = dir.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_TRUNCATE | LANDLOCK_ACCESS_FS_WRITE_FILE,
                  parent, LANDLOCK_ACCESS_FS_WRITE_FILE);
    int fd = open(target.c_str(), O_RDWR | O_NONBLOCK | O_TRUNC);
    if (fd < 0) {
      _exit(ClassifyFs(fd));
    }
    close(fd);
    _exit(kAllowed);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

// A layer that does not handle TRUNCATE does not restrict truncation, even
// when stacked beneath a layer that allows it.
TEST(LandlockV3ExtraTest, LayerWithoutTruncateDoesNotRestrict) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(dir.path(), "content", 0600));
  static std::string target;
  static std::string parent;
  target = file.path();
  parent = dir.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    // First layer handles only READ_FILE; it must not restrict truncation.
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_READ_FILE, parent,
                  LANDLOCK_ACCESS_FS_READ_FILE);
    // Second layer handles and grants TRUNCATE.
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_TRUNCATE, parent,
                  LANDLOCK_ACCESS_FS_TRUNCATE);
    _exit(ClassifyFs(truncate(target.c_str(), 0)));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

// Truncating a directory fails with EISDIR before the Landlock check, as in
// Linux's vfs_truncate().
TEST(LandlockV3ExtraTest, TruncateDirectoryReportsEisdirNotEacces) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  static std::string target;
  target = dir.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicyDenyingAll(LANDLOCK_ACCESS_FS_TRUNCATE);
    if (truncate(target.c_str(), 0) == 0) {
      _exit(kOther);
    }
    _exit(errno == EISDIR ? kAllowed : (errno == EACCES ? kDenied : kOther));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

// Mount writability is checked before a pathname TRUNCATE denial.
TEST(LandlockV3ExtraTest, TruncateReadOnlyMountReportsErofsNotEacces) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(dir.path(), "content", 0600));
  ASSERT_THAT(
      mount(dir.path().c_str(), dir.path().c_str(), nullptr, MS_BIND, nullptr),
      SyscallSucceeds());
  auto unmount = Cleanup([&] { umount2(dir.path().c_str(), MNT_DETACH); });
  ASSERT_THAT(mount(nullptr, dir.path().c_str(), nullptr,
                    MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr),
              SyscallSucceeds());

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    if (truncate(file.path().c_str(), 0) != -1 || errno != EROFS) {
      _exit(kSetup);
    }
    ApplyFsPolicyDenyingAll(LANDLOCK_ACCESS_FS_TRUNCATE);
    const int rc = truncate(file.path().c_str(), 0);
    _exit(rc == -1 && errno == EROFS ? kAllowed : kOther);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

// A running executable's write exclusion precedes a pathname TRUNCATE denial.
TEST(LandlockV3ExtraTest, TruncateRunningExecutableReportsEtxtbsyNotEacces) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const std::string blob = ASSERT_NO_ERRNO_AND_VALUE(
      GetContents(RunfilePath("test/syscalls/linux/exec_etxtbsy_workload")));
  const TempPath binary = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), blob, 0755));
  int ready[2];
  ASSERT_THAT(pipe(ready), SyscallSucceeds());
  auto close_ready = Cleanup([&] {
    close(ready[0]);
    close(ready[1]);
  });
  pid_t child;
  int execve_errno;
  Cleanup kill_child = ASSERT_NO_ERRNO_AND_VALUE(ForkAndExec(
      binary.path(), {binary.path()}, {},
      [&] {
        if (dup2(ready[1], STDOUT_FILENO) < 0) {
          _exit(kSetup);
        }
      },
      &child, &execve_errno));
  ASSERT_EQ(execve_errno, 0);
  char byte;
  ASSERT_THAT(RetryEINTR(read)(ready[0], &byte, 1),
              SyscallSucceedsWithValue(1));
  ASSERT_THAT(truncate(binary.path().c_str(), 0),
              SyscallFailsWithErrno(ETXTBSY));

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicyDenyingAll(LANDLOCK_ACCESS_FS_TRUNCATE);
    _exit(truncate(binary.path().c_str(), 0) == -1 && errno == ETXTBSY
              ? kAllowed
              : kOther);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
  kill_child.Release()();
  EXPECT_THAT(truncate(binary.path().c_str(), 0), SyscallSucceeds());
}

// A transferred FD retains the producer's open-time rights after it exits.
TEST(LandlockV3ExtraTest, TransferredFdKeepsTruncateRightsAfterProducerExit) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  for (bool producer_restricted : {false, true}) {
    const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(
        TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), "content", 0600));
    int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
      int sockets[2];
      if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sockets) != 0) {
        _exit(kSetup);
      }
      pid_t producer = fork();
      if (producer < 0) {
        _exit(kSetup);
      }
      if (producer == 0) {
        close(sockets[0]);
        if (producer_restricted) {
          landlock_ruleset_attr attr = {};
          attr.handled_access_fs = LANDLOCK_ACCESS_FS_TRUNCATE;
          int ruleset_fd = landlock_create_ruleset(&attr, sizeof(attr), 0);
          if (ruleset_fd < 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
              landlock_restrict_self(ruleset_fd, 0) != 0) {
            _exit(kSetup);
          }
          close(ruleset_fd);
        }
        int fd = open(file.path().c_str(), O_WRONLY);
        if (fd < 0) {
          _exit(kSetup);
        }
        char byte = 0;
        struct iovec iov = {&byte, sizeof(byte)};
        alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
        struct msghdr message = {};
        message.msg_iov = &iov;
        message.msg_iovlen = 1;
        message.msg_control = control;
        message.msg_controllen = sizeof(control);
        struct cmsghdr* cmsg = CMSG_FIRSTHDR(&message);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(fd));
        memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
        if (sendmsg(sockets[1], &message, 0) != 1) {
          _exit(kSetup);
        }
        close(fd);
        close(sockets[1]);
        _exit(kAllowed);
      }
      close(sockets[1]);
      char byte;
      struct iovec iov = {&byte, sizeof(byte)};
      alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(int))] = {};
      struct msghdr message = {};
      message.msg_iov = &iov;
      message.msg_iovlen = 1;
      message.msg_control = control;
      message.msg_controllen = sizeof(control);
      if (recvmsg(sockets[0], &message, 0) != 1 ||
          (message.msg_flags & MSG_CTRUNC) != 0) {
        _exit(kSetup);
      }
      struct cmsghdr* cmsg = CMSG_FIRSTHDR(&message);
      if (cmsg == nullptr || cmsg->cmsg_level != SOL_SOCKET ||
          cmsg->cmsg_type != SCM_RIGHTS ||
          cmsg->cmsg_len != CMSG_LEN(sizeof(int))) {
        _exit(kSetup);
      }
      int fd;
      memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
      close(sockets[0]);
      int producer_status;
      if (waitpid(producer, &producer_status, 0) != producer ||
          !WIFEXITED(producer_status) ||
          WEXITSTATUS(producer_status) != kAllowed) {
        _exit(kSetup);
      }
      if (!producer_restricted) {
        ApplyFsPolicyDenyingAll(LANDLOCK_ACCESS_FS_TRUNCATE);
      }
      MaybeSave();
      int rc = ftruncate(fd, 0);
      int error = errno;
      struct stat st;
      if (fstat(fd, &st) != 0 || st.st_size != (producer_restricted ? 7 : 0)) {
        _exit(kOther);
      }
      close(fd);
      if (producer_restricted) {
        _exit(rc == -1 && error == EACCES ? kAllowed : kOther);
      }
      _exit(rc == 0 ? kAllowed : kOther);
    }));
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
        << "producer restricted: " << producer_restricted << ", status "
        << status;
  }
}

// A rule on a regular file may grant LANDLOCK_ACCESS_FS_TRUNCATE, as a rule on
// a directory does. A ruleset that handles TRUNCATE must accept a file rule
// that names it, since TRUNCATE is one of the rights that apply to a file.
TEST(LandlockV3ExtraTest, FileRuleCanGrantTruncate) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFile());
  landlock_ruleset_attr ruleset_attr = {};
  ruleset_attr.handled_access_fs =
      LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
  const int ruleset =
      landlock_create_ruleset(&ruleset_attr, sizeof(ruleset_attr), 0);
  ASSERT_THAT(ruleset, SyscallSucceeds());

  const int parent = open(file.path().c_str(), O_PATH | O_CLOEXEC);
  ASSERT_THAT(parent, SyscallSucceeds());
  landlock_path_beneath_attr rule = {};
  rule.allowed_access =
      LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
  rule.parent_fd = parent;
  EXPECT_THAT(landlock_add_rule(ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0),
              SyscallSucceeds());
  EXPECT_THAT(close(parent), SyscallSucceeds());
  EXPECT_THAT(close(ruleset), SyscallSucceeds());
}

// A reparenting rename must not grant the moved file a right it lacks at its
// source. Both directories allow reparenting, but only the destination grants
// TRUNCATE, so moving the file there fails with EXDEV.
TEST(LandlockV3ExtraTest, RenameCannotGainTruncate) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath parent = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath src_dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(parent.path()));
  const TempPath dst_dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(parent.path()));
  TempPath src =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(src_dir.path()));
  static std::string from;
  static std::string to;
  static std::string srcd;
  static std::string dstd;
  from = src.release();
  to = JoinPath(dst_dir.path(), "moved");
  srcd = src_dir.path();
  dstd = dst_dir.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyTwoDirPolicy(LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE,
                      srcd, LANDLOCK_ACCESS_FS_REFER, dstd,
                      LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE);
    _exit(ClassifyRefer(rename(from.c_str(), to.c_str())));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kExdev)
      << "exit status " << status;
}

// A reparenting link must not grant the new file a right it lacks at its
// source either, so linking into a directory that grants TRUNCATE when the
// source directory does not fails with EXDEV.
TEST(LandlockV3ExtraTest, LinkCannotGainTruncate) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath parent = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath src_dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(parent.path()));
  const TempPath dst_dir =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDirIn(parent.path()));
  TempPath src =
      ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateFileIn(src_dir.path()));
  static std::string from;
  static std::string to;
  static std::string srcd;
  static std::string dstd;
  from = src.release();
  to = JoinPath(dst_dir.path(), "linked");
  srcd = src_dir.path();
  dstd = dst_dir.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyTwoDirPolicy(LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE,
                      srcd, LANDLOCK_ACCESS_FS_REFER, dstd,
                      LANDLOCK_ACCESS_FS_REFER | LANDLOCK_ACCESS_FS_TRUNCATE);
    _exit(ClassifyRefer(link(from.c_str(), to.c_str())));
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kExdev)
      << "exit status " << status;
}

// O_TRUNC of an existing regular file needs TRUNCATE in addition to the rights
// for its access mode: a domain that grants WRITE_FILE but not TRUNCATE denies
// the open and leaves the file intact, while one that also grants TRUNCATE
// truncates it.
TEST(LandlockV3ExtraTest, OpenTruncExistingRegularFileNeedsTruncate) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const TempPath dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  const TempPath file = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(dir.path(), "content", 0600));
  static std::string allowed;
  static std::string target;
  allowed = dir.path();
  target = file.path();

  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE,
                  allowed, LANDLOCK_ACCESS_FS_WRITE_FILE);
    const int fd = open(target.c_str(), O_WRONLY | O_TRUNC);
    if (fd >= 0) {
      close(fd);
      _exit(kOther);
    }
    if (errno != EACCES) _exit(kOther);
    struct stat st;
    if (stat(target.c_str(), &st) != 0 || st.st_size == 0) _exit(kOther);
    _exit(kDenied);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kDenied)
      << "exit status " << status;

  status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicy(LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE,
                  allowed,
                  LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE);
    const int fd = open(target.c_str(), O_WRONLY | O_TRUNC);
    if (fd < 0) _exit(kOther);
    close(fd);
    struct stat st;
    if (stat(target.c_str(), &st) != 0 || st.st_size != 0) _exit(kOther);
    _exit(kAllowed);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
}

// A running executable's write exclusion precedes an O_TRUNC open's TRUNCATE
// denial, so O_RDONLY|O_TRUNC of a busy executable reports ETXTBSY, not EACCES:
// the truncation that the open would trigger acquires write access first.
TEST(LandlockV3ExtraTest, TruncatingOpenOfRunningExecutableReportsEtxtbsy) {
  ASSERT_LANDLOCK_ABI_SUPPORTED(3);

  const std::string blob = ASSERT_NO_ERRNO_AND_VALUE(
      GetContents(RunfilePath("test/syscalls/linux/exec_etxtbsy_workload")));
  const TempPath binary = ASSERT_NO_ERRNO_AND_VALUE(
      TempPath::CreateFileWith(GetAbsoluteTestTmpdir(), blob, 0755));
  int ready[2];
  ASSERT_THAT(pipe(ready), SyscallSucceeds());
  auto close_ready = Cleanup([&] {
    close(ready[0]);
    close(ready[1]);
  });
  pid_t child;
  int execve_errno;
  Cleanup kill_child = ASSERT_NO_ERRNO_AND_VALUE(ForkAndExec(
      binary.path(), {binary.path()}, {},
      [&] {
        if (dup2(ready[1], STDOUT_FILENO) < 0) {
          _exit(kSetup);
        }
      },
      &child, &execve_errno));
  ASSERT_EQ(execve_errno, 0);
  char byte;
  ASSERT_THAT(RetryEINTR(read)(ready[0], &byte, 1),
              SyscallSucceedsWithValue(1));

  static std::string target;
  target = binary.path();
  int status = ASSERT_NO_ERRNO_AND_VALUE(InForkedProcess([&] {
    ApplyFsPolicyDenyingAll(LANDLOCK_ACCESS_FS_TRUNCATE);
    const int fd = open(target.c_str(), O_RDONLY | O_TRUNC);
    if (fd >= 0) {
      close(fd);
      _exit(kOther);
    }
    _exit(errno == ETXTBSY ? kAllowed : kOther);
  }));
  EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == kAllowed)
      << "exit status " << status;
  kill_child.Release()();
}

}  // namespace
}  // namespace testing
}  // namespace gvisor

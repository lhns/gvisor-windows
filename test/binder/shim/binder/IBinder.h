// The one libbinder constant binderDriverInterfaceTest uses.
#pragma once
#include <linux/android/binder.h>
namespace android {
class IBinder {
 public:
  enum { PING_TRANSACTION = B_PACK_CHARS('_', 'P', 'N', 'G') };
};
}  // namespace android

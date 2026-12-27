// libbinder's driver-feature probe: reads /dev/binderfs/features/<name>.
#pragma once
#include <stdio.h>
#include <string>
namespace android {
class ProcessState {
 public:
  enum class DriverFeature { ONEWAY_SPAM_DETECTION, EXTENDED_ERROR, FREEZE_NOTIFICATION };
  static bool isDriverFeatureEnabled(DriverFeature f) {
    const char* n = f == DriverFeature::FREEZE_NOTIFICATION ? "freeze_notification"
                    : f == DriverFeature::EXTENDED_ERROR    ? "extended_error"
                                                            : "oneway_spam_detection";
    FILE* fp = fopen((std::string("/dev/binderfs/features/") + n).c_str(), "r");
    if (!fp) return false;
    int c = fgetc(fp);
    fclose(fp);
    return c == '1';
  }
};
}  // namespace android

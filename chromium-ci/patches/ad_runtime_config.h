// AI-Native Anti-Detect OS — Native C++ Chromium Runtime Fingerprint Config
// Drop into: third_party/blink/renderer/core/antidetect/ad_runtime_config.h
// Reads JSON from --ad-config=<path> once per process (shared cleanly by Main Thread + Workers).
#ifndef THIRD_PARTY_BLINK_RENDERER_CORE_ANTIDETECT_AD_RUNTIME_CONFIG_H_
#define THIRD_PARTY_BLINK_RENDERER_CORE_ANTIDETECT_AD_RUNTIME_CONFIG_H_

#include <cstdint>
#include <string>
#include <unordered_set>

namespace antidetect {

struct NativeSeeds {
  uint32_t master_seed = 0;
  uint32_t canvas_seed = 0;
  uint32_t webgl_seed = 0;
  uint32_t audio_seed = 0;
  uint32_t rects_seed = 0;
  uint32_t media_device_seed = 0;
};

class RuntimeConfig {
 public:
  static const RuntimeConfig& Get();

  bool enabled() const { return enabled_; }
  const NativeSeeds& seeds() const { return seeds_; }
  const std::string& webgl_vendor() const { return webgl_vendor_; }
  const std::string& webgl_renderer() const { return webgl_renderer_; }
  const std::string& webrtc_mode() const { return webrtc_mode_; }
  const std::string& webrtc_public_ip() const { return webrtc_public_ip_; }
  const std::string& webrtc_local_ip() const { return webrtc_local_ip_; }
  int hardware_concurrency() const { return hardware_concurrency_; }
  int device_memory() const { return device_memory_; }

  // Deterministic per-profile noise helpers (identical across Main Thread & OffscreenCanvas Workers)
  int8_t CanvasChannelDelta(uint32_t x, uint32_t y, uint8_t channel) const;
  float AudioSampleDelta(uint32_t sample_index) const;
  double RectSubpixelDelta(uint32_t element_hash) const;
  bool IsFontAllowed(const std::string& family_lower) const;

 private:
  RuntimeConfig();
  void LoadFromPath(const std::string& path);

  bool enabled_ = false;
  NativeSeeds seeds_;
  std::string webgl_vendor_;
  std::string webgl_renderer_;
  std::string webrtc_mode_ = "altered";
  std::string webrtc_public_ip_;
  std::string webrtc_local_ip_;
  int hardware_concurrency_ = 0;
  int device_memory_ = 0;
  std::unordered_set<std::string> allowed_fonts_;
};

}  // namespace antidetect

#endif  // THIRD_PARTY_BLINK_RENDERER_CORE_ANTIDETECT_AD_RUNTIME_CONFIG_H_

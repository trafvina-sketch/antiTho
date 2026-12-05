// AI-Native Anti-Detect OS — Native C++ Chromium Runtime Fingerprint Config Implementation
// Drop into: third_party/blink/renderer/core/antidetect/ad_runtime_config.cc
#include "third_party/blink/renderer/core/antidetect/ad_runtime_config.h"

#include <algorithm>
#include <cctype>
#include "base/command_line.h"
#include "base/files/file_path.h"
#include "base/files/file_util.h"
#include "base/json/json_reader.h"
#include "base/no_destructor.h"
#include "base/values.h"

namespace antidetect {

namespace {
// SplitMix32 fast deterministic hash (uniform, zero global mutable state -> thread/worker safe)
inline uint32_t Mix32(uint32_t x) {
  x += 0x9e3779b9U;
  x = (x ^ (x >> 16)) * 0x85ebca6bU;
  x = (x ^ (x >> 13)) * 0xc2b2ae35U;
  return x ^ (x >> 16);
}
}  // namespace

const RuntimeConfig& RuntimeConfig::Get() {
  static const base::NoDestructor<RuntimeConfig> instance;
  return *instance;
}

RuntimeConfig::RuntimeConfig() {
  const auto* cmd = base::CommandLine::ForCurrentProcess();
  if (!cmd || !cmd->HasSwitch("ad-config")) {
    return;
  }
  LoadFromPath(cmd->GetSwitchValueASCII("ad-config"));
}

void RuntimeConfig::LoadFromPath(const std::string& path) {
  std::string raw;
  if (!base::ReadFileToString(base::FilePath::FromUTF8Unsafe(path), &raw)) {
    return;
  }
  auto parsed = base::JSONReader::ReadDict(raw);
  if (!parsed) {
    return;
  }
  enabled_ = true;

  if (const auto* s = parsed->FindString("webgl_vendor")) webgl_vendor_ = *s;
  if (const auto* s = parsed->FindString("webgl_renderer")) webgl_renderer_ = *s;
  if (auto v = parsed->FindInt("hardware_concurrency")) hardware_concurrency_ = *v;
  if (auto v = parsed->FindInt("device_memory")) device_memory_ = *v;

  if (const auto* seeds = parsed->FindDict("native_seeds")) {
    if (auto v = seeds->FindDouble("master_seed")) seeds_.master_seed = static_cast<uint32_t>(*v);
    if (auto v = seeds->FindDouble("canvas_seed")) seeds_.canvas_seed = static_cast<uint32_t>(*v);
    if (auto v = seeds->FindDouble("webgl_seed")) seeds_.webgl_seed = static_cast<uint32_t>(*v);
    if (auto v = seeds->FindDouble("audio_seed")) seeds_.audio_seed = static_cast<uint32_t>(*v);
    if (auto v = seeds->FindDouble("rects_seed")) seeds_.rects_seed = static_cast<uint32_t>(*v);
    if (auto v = seeds->FindDouble("media_device_seed")) seeds_.media_device_seed = static_cast<uint32_t>(*v);
  }

  if (const auto* wrtc = parsed->FindDict("webrtc")) {
    if (const auto* s = wrtc->FindString("mode")) webrtc_mode_ = *s;
    if (const auto* s = wrtc->FindString("public_ip")) webrtc_public_ip_ = *s;
    if (const auto* s = wrtc->FindString("local_ip")) webrtc_local_ip_ = *s;
  }

  if (const auto* fonts = parsed->FindList("fonts")) {
    for (const auto& f : *fonts) {
      if (f.is_string()) {
        std::string low = f.GetString();
        std::transform(low.begin(), low.end(), low.begin(), [](unsigned char c) { return std::tolower(c); });
        allowed_fonts_.insert(std::move(low));
      }
    }
  }
}

int8_t RuntimeConfig::CanvasChannelDelta(uint32_t x, uint32_t y, uint8_t channel) const {
  if (!enabled_ || seeds_.canvas_seed == 0) return 0;
  uint32_t h = Mix32(seeds_.canvas_seed ^ (x * 73856093U) ^ (y * 19349663U) ^ channel);
  // Sparse micro-perturbation (~3% pixels by +/-1 LSB: visually invisible, unique stable hash)
  if ((h & 0x1F) != 0) return 0;
  return (h & 0x20) ? 1 : -1;
}

float RuntimeConfig::AudioSampleDelta(uint32_t sample_index) const {
  if (!enabled_ || seeds_.audio_seed == 0) return 0.0f;
  uint32_t h = Mix32(seeds_.audio_seed ^ (sample_index * 2654435761U));
  double unit = (static_cast<double>(h) / 4294967295.0) * 2.0 - 1.0;
  return static_cast<float>(unit * 1.0e-7);
}

double RuntimeConfig::RectSubpixelDelta(uint32_t element_hash) const {
  if (!enabled_ || seeds_.rects_seed == 0) return 0.0;
  uint32_t h = Mix32(seeds_.rects_seed ^ element_hash);
  double unit = (static_cast<double>(h) / 4294967295.0) * 2.0 - 1.0;
  return unit * 0.0004;
}

bool RuntimeConfig::IsFontAllowed(const std::string& family_lower) const {
  if (!enabled_ || allowed_fonts_.empty()) return true;
  return allowed_fonts_.count(family_lower) > 0;
}

}  // namespace antidetect

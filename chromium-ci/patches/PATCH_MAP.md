# Chromium C++ Anti-Detect Patch Map (Target: Chromium 158+)

Tài liệu này liệt kê chính xác các điểm hook C++ kết nối trực tiếp với `antidetect::RuntimeConfig` (`--ad-config=<ad_profile_config.json>`) và đảm bảo **Main Thread + Dedicated/Shared/Service Workers** cùng đọc 1 nguồn sự thật duy nhất (không cần tiêm JS, không cần mở CDP khi lướt tay).

| Patch Module | File nguồn Chromium | Điểm hook C++ | Ghi chú đồng bộ Worker |
| :--- | :--- | :--- | :--- |
| **01. Flag Forward** | `content/browser/renderer_host/render_process_host_impl.cc` | Thêm `"ad-config"` vào `kSwitchNames` trong `PropagateBrowserCommandLineToRenderer()` | Bắt buộc để mọi Renderer & Worker process nhận `--ad-config`. |
| **02. Canvas 2D / Offscreen** | `third_party/blink/renderer/platform/graphics/static_bitmap_image.cc` & `canvas_rendering_context_2d.cc` | Áp `CanvasChannelDelta(x, y, c)` trước khi trả buffer ở `GetImageData`, `ToDataURL`, `ToBlob` | Áp tại tầng Skia/ImageBuffer nên tự động nhất quán giữa Canvas2D và OffscreenCanvas trong Worker. |
| **03. WebGL / WebGL2** | `third_party/blink/renderer/modules/webgl/webgl_rendering_context_base.cc` | Ghi đè `UNMASKED_VENDOR_WEBGL`, `UNMASKED_RENDERER_WEBGL` từ `RuntimeConfig`, áp micro-delta tại `readPixels` | Khớp 100% Real-Device Corpus & `gl.getParameter`. |
| **04. AudioContext** | `third_party/blink/renderer/modules/webaudio/audio_buffer.cc` & `offline_audio_context.cc` | Cộng `AudioSampleDelta(i)` khi hoàn tất render buffer (`getChannelData` / `copyFromChannel`) | Nhiễu `1e-7` bất biến theo `audio_seed`, không méo âm thanh. |
| **05. ClientRects** | `third_party/blink/renderer/core/dom/element.cc` | Cộng `RectSubpixelDelta(hash)` trong `getBoundingClientRect()` và `getClientRects()` | Giữ layout ổn định, chống trùng hash DOMRect giữa các profile. |
| **06. Font Sandbox** | `third_party/blink/renderer/platform/fonts/font_cache.cc` & `font_access/font_manager.cc` | Lọc font hệ thống theo `RuntimeConfig::IsFontAllowed()` | Chặn lộ font lạ cài trên máy chủ Windows khi giả lập profile khác. |
| **07. Hardware / Memory** | `third_party/blink/renderer/core/frame/navigator_concurrent_hardware.cc` & `navigator_device_memory.cc` | Trả trực tiếp `hardware_concurrency()` và `device_memory()` | Đồng bộ cả `navigator.*` ở Main Thread và `WorkerNavigator` trong Worker. |
| **08. WebRTC Altered** | `third_party/blink/renderer/modules/peerconnection/rtc_peer_connection.cc` & `third_party/webrtc/p2p/base/p2p_transport_channel.cc` | Khi `webrtc_mode == "altered"`, thay thế IP srflx/host candidate bằng `webrtc_public_ip()` và `webrtc_local_ip()` | Vượt kiểm tra WebRTC leak mà không bị gắn cờ "tắt WebRTC bất thường". |
| **09. CDP Stealth** | `v8/src/inspector/v8-runtime-agent-impl.cc` | Không phát side-effect `executionContextCreated` lộ khi chạy isolated world (kiểu `rebrowser-patches`) | Chỉ kích hoạt khi Automation/MCP mở cổng `--remote-debugging-port`. |

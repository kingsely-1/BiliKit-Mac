import Foundation

/// 播放时首选的视频编码格式。
///
/// BiliKit 的 DASH→HLS 播放桥当前支持 HEVC (H.265) 与 AVC (H.264)：
/// - `auto`：默认策略，优先 HEVC，不支持或起播失败时自动回退 AVC。
/// - `hevc`：优先 HEVC，不自动回退 AVC（适合测试 HEVC 硬解）。
/// - `avc`：当 playurl 同时提供 AVC 轨时优先使用 AVC（并跳过仅配 HEVC 的 HDR 档）。
public enum PlaybackVideoCodecPreference: String, Sendable, Equatable, CaseIterable, Identifiable {
    case auto
    case hevc
    case avc

    public var id: String { rawValue }
}

/// 每次新 load 读一次的播放偏好快照，由 App 层组装后经 `AVPlayerEngine` 的 provider 交给引擎。
///
/// 设置变化不触碰当前播放项，下一次 load 才生效。`allowsHDRVideo` 已经合并了“HDR 视频”开关与 App
/// 能看到的环境条件（窗口所在屏幕、低电量、网络），引擎再加上 `AVPlayer.eligibleForHDRPlayback`。
/// `allowsLosslessAudio` 就是“无损音频”开关：为 false 时不提供原声的无损版本，也不读它的 SIDX。
public struct PlaybackLoadPreferences: Sendable, Equatable {
    public let sourcePreference: PlaybackSourcePreference
    public let allowsHDRVideo: Bool
    public let allowsLosslessAudio: Bool
    /// 开启后 `DASHToHLSBridge` 只输出单档视频、单音频组并禁用 I-frame 副轨，
    /// 避免 AVPlayer ABR 切档时并发创建第二个硬件解码会话（如 Sm8750Video 触发 -12910）。
    public let singleSessionHardwareDecode: Bool
    public let videoCodecPreference: PlaybackVideoCodecPreference

    public init(
        sourcePreference: PlaybackSourcePreference,
        allowsHDRVideo: Bool,
        allowsLosslessAudio: Bool,
        singleSessionHardwareDecode: Bool = false,
        videoCodecPreference: PlaybackVideoCodecPreference = .auto
    ) {
        self.sourcePreference = sourcePreference
        self.allowsHDRVideo = allowsHDRVideo
        self.allowsLosslessAudio = allowsLosslessAudio
        self.singleSessionHardwareDecode = singleSessionHardwareDecode
        self.videoCodecPreference = videoCodecPreference
    }
}

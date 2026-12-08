//! Ogg/Opus voice notes (`audio/ogg; codecs=opus`): header parsing, duration
//! and (with the local engine) decoding to 16 kHz mono `f32` samples.

use std::io::Cursor;

use anyhow::{Context, Result, anyhow, bail};

/// Opus always runs at 48 kHz internally; granule positions count 48 kHz samples.
const OPUS_RATE: u64 = 48_000;

#[derive(Debug, Clone, PartialEq)]
pub struct OpusInfo {
    pub channels: u8,
    /// Sample rate of the original recording (informational, from `OpusHead`).
    pub input_sample_rate: u32,
    /// 48 kHz samples to drop at the start.
    pub pre_skip: u16,
    /// Gain to apply, Q7.8 dB.
    pub output_gain: i16,
    pub mapping_family: u8,
    /// Playback length in seconds.
    pub duration_secs: f64,
}

impl OpusInfo {
    /// The sample rate to declare to Google Speech-to-Text for `OGG_OPUS`
    /// (one of the rates Opus supports; the stream's own rate when it is one).
    pub fn google_sample_rate(&self) -> u32 {
        match self.input_sample_rate {
            r @ (8000 | 12000 | 16000 | 24000 | 48000) => r,
            _ => 48000,
        }
    }
}

pub fn is_ogg(data: &[u8]) -> bool {
    data.starts_with(b"OggS")
}

fn parse_head(p: &[u8]) -> Result<OpusInfo> {
    if p.len() < 19 || &p[..8] != b"OpusHead" {
        bail!("not an Ogg/Opus stream (missing OpusHead)");
    }
    if p[8] >> 4 != 0 {
        bail!("unsupported Ogg/Opus version {}", p[8]);
    }
    let info = OpusInfo {
        channels: p[9],
        pre_skip: u16::from_le_bytes([p[10], p[11]]),
        input_sample_rate: u32::from_le_bytes([p[12], p[13], p[14], p[15]]),
        output_gain: i16::from_le_bytes([p[16], p[17]]),
        mapping_family: p[18],
        duration_secs: 0.0,
    };
    if info.channels == 0 {
        bail!("invalid Ogg/Opus header: zero channels");
    }
    if info.mapping_family != 0 {
        // Families 1/255 carry a table; only a single coded stream is supported.
        let streams = *p.get(19).context("truncated OpusHead")?;
        if streams != 1 {
            bail!("multistream Opus ({streams} streams) is not supported");
        }
    }
    Ok(info)
}

fn reader(data: &[u8]) -> ogg::PacketReader<Cursor<&[u8]>> {
    ogg::PacketReader::new(Cursor::new(data))
}

fn ogg_err(e: ogg::OggReadError) -> anyhow::Error {
    anyhow!("corrupt Ogg stream: {e}")
}

/// Headers and duration, without decoding.
pub fn probe(data: &[u8]) -> Result<OpusInfo> {
    if !is_ogg(data) {
        bail!("not an Ogg file");
    }
    let mut r = reader(data);
    let head = r.read_packet().map_err(ogg_err)?.context("empty Ogg stream")?;
    let serial = head.stream_serial();
    let mut info = parse_head(&head.data)?;
    let mut last_granule = 0u64;
    while let Some(p) = r.read_packet().map_err(ogg_err)? {
        let gp = p.absgp_page();
        // u64::MAX (-1) marks pages on which no packet ends.
        if p.stream_serial() == serial && gp != u64::MAX {
            last_granule = last_granule.max(gp);
        }
    }
    info.duration_secs = last_granule.saturating_sub(u64::from(info.pre_skip)) as f64 / OPUS_RATE as f64;
    Ok(info)
}

/// Decode to 16 kHz mono samples in [-1, 1] (libopus resamples and downmixes).
#[cfg(feature = "local-stt")]
pub fn decode_16k_mono(data: &[u8], max_secs: u64) -> Result<Vec<f32>> {
    const RATE: usize = 16_000;
    let mut r = reader(data);
    let head = r.read_packet().map_err(ogg_err)?.context("empty Ogg stream")?;
    let serial = head.stream_serial();
    let info = parse_head(&head.data)?;
    let mut decoder =
        opus::Decoder::new(RATE as u32, opus::Channels::Mono).map_err(|e| anyhow!("opus decoder: {e}"))?;
    let limit = (max_secs as usize).saturating_mul(RATE) + RATE;
    let mut out: Vec<f32> = Vec::new();
    let mut buf = vec![0f32; RATE * 120 / 1000]; // longest Opus packet: 120 ms
    let mut audio_packets = 0usize;
    let mut bad_packets = 0usize;
    let mut seen_tags = false;
    while let Some(p) = r.read_packet().map_err(ogg_err)? {
        if p.stream_serial() != serial {
            continue;
        }
        if !seen_tags {
            seen_tags = true; // the second packet is OpusTags
            continue;
        }
        audio_packets += 1;
        match decoder.decode_float(&p.data, &mut buf, false) {
            Ok(n) => out.extend_from_slice(&buf[..n.min(buf.len())]),
            Err(_) => {
                // Conceal a damaged packet rather than failing the whole note.
                bad_packets += 1;
                if let Ok(n) = decoder.decode_float(&[], &mut buf, false) {
                    out.extend_from_slice(&buf[..n.min(buf.len())]);
                }
            }
        }
        if out.len() > limit {
            bail!("recording is longer than {max_secs} s");
        }
    }
    if audio_packets == 0 {
        bail!("the recording contains no audio");
    }
    if bad_packets * 2 > audio_packets {
        bail!("the recording is damaged ({bad_packets} of {audio_packets} packets undecodable)");
    }
    let skip = (usize::from(info.pre_skip) * RATE / OPUS_RATE as usize).min(out.len());
    out.drain(..skip);
    if info.output_gain != 0 {
        let gain = 10f32.powf(f32::from(info.output_gain) / (20.0 * 256.0));
        for s in &mut out {
            *s = (*s * gain).clamp(-1.0, 1.0);
        }
    }
    Ok(out)
}

/// Test helpers: synthesise Ogg/Opus voice notes.
#[cfg(all(test, feature = "local-stt"))]
pub mod testdata {
    /// `secs` seconds of a 440 Hz tone, mono, encoded like a WhatsApp voice
    /// note (16 kHz input, 20 ms packets).
    pub fn tone_ogg(secs: f32) -> Vec<u8> {
        const RATE: u32 = 16_000;
        const FRAME: usize = 320; // 20 ms
        let mut enc = opus::Encoder::new(RATE, opus::Channels::Mono, opus::Application::Voip).unwrap();
        let pre_skip = enc.get_lookahead().unwrap() as u16 * 3; // in 48 kHz samples
        let mut out = Vec::new();
        {
            let mut w = ogg::PacketWriter::new(&mut out);
            let mut head = b"OpusHead".to_vec();
            head.push(1);
            head.push(1);
            head.extend_from_slice(&pre_skip.to_le_bytes());
            head.extend_from_slice(&RATE.to_le_bytes());
            head.extend_from_slice(&0i16.to_le_bytes());
            head.push(0);
            w.write_packet(head, 7, ogg::PacketWriteEndInfo::EndPage, 0).unwrap();
            let mut tags = b"OpusTags".to_vec();
            tags.extend_from_slice(&4u32.to_le_bytes());
            tags.extend_from_slice(b"test");
            tags.extend_from_slice(&0u32.to_le_bytes());
            w.write_packet(tags, 7, ogg::PacketWriteEndInfo::EndPage, 0).unwrap();
            let total = (secs * RATE as f32) as usize;
            let frames = total.div_ceil(FRAME);
            let mut granule = u64::from(pre_skip);
            for f in 0..frames {
                let pcm: Vec<f32> = (0..FRAME)
                    .map(|i| {
                        let t = (f * FRAME + i) as f32 / RATE as f32;
                        0.3 * (2.0 * std::f32::consts::PI * 440.0 * t).sin()
                    })
                    .collect();
                let packet = enc.encode_vec_float(&pcm, 4000).unwrap();
                granule += (FRAME * 3) as u64;
                let end = if f + 1 == frames {
                    ogg::PacketWriteEndInfo::EndStream
                } else {
                    ogg::PacketWriteEndInfo::NormalPacket
                };
                w.write_packet(packet, 7, end, granule).unwrap();
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_opus() {
        assert!(probe(b"ID3 not ogg").is_err());
        assert!(probe(b"OggS garbage").is_err());
        assert!(parse_head(b"OpusHeadX").is_err());
        let mut h = b"OpusHead".to_vec();
        h.extend_from_slice(&[1, 2, 0x38, 0x01, 0x80, 0x3e, 0, 0, 0, 0, 1, 2]);
        assert!(parse_head(&h).unwrap_err().to_string().contains("multistream"));
    }

    #[cfg(feature = "local-stt")]
    #[test]
    fn probe_and_decode_voice_note() {
        let ogg = testdata::tone_ogg(2.5);
        let info = probe(&ogg).unwrap();
        assert_eq!(info.channels, 1);
        assert_eq!(info.input_sample_rate, 16_000);
        assert_eq!(info.google_sample_rate(), 16_000);
        assert!((info.duration_secs - 2.5).abs() < 0.05, "{}", info.duration_secs);

        let pcm = decode_16k_mono(&ogg, 60).unwrap();
        let secs = pcm.len() as f64 / 16_000.0;
        assert!((secs - 2.5).abs() < 0.05, "{secs}");
        let rms = (pcm.iter().map(|s| s * s).sum::<f32>() / pcm.len() as f32).sqrt();
        assert!(rms > 0.1 && rms < 0.4, "tone survives the round trip: rms={rms}");
        assert!(decode_16k_mono(&ogg, 1).unwrap_err().to_string().contains("longer"));
    }
}

// Copyright 2026 Kurt Schwehr & Contributors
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

//! OMG DDS-Monitoring 1.0 Beta2 (`monitoring_statistics.idl`) stat types and online accumulators.

#![forbid(unsafe_code)]

use dds_primitives::{DdsResult, ReturnCode, SliceReader, SliceWriter};

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct Int32Stat {
    pub period_ms: u32,
    pub count: u32,
    pub mean: i32,
    pub min: i32,
    pub max: i32,
}

impl Int32Stat {
    pub const WIRE_LEN: usize = 20;

    pub fn validate(&self) -> DdsResult<()> {
        if self.count == 0 {
            if self.mean != 0 || self.min != 0 || self.max != 0 {
                return Err(ReturnCode::BadParameter);
            }
        } else if self.min > self.mean || self.mean > self.max {
            return Err(ReturnCode::BadParameter);
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        self.validate()?;
        w.write_u32(self.period_ms)?;
        w.write_u32(self.count)?;
        w.write_i32(self.mean)?;
        w.write_i32(self.min)?;
        w.write_i32(self.max)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let st = Self {
            period_ms: r.read_u32()?,
            count: r.read_u32()?,
            mean: r.read_i32()?,
            min: r.read_i32()?,
            max: r.read_i32()?,
        };
        st.validate()?;
        Ok(st)
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct PercentStat {
    pub period_ms: u32,
    pub count: u32,
    pub mean: u8,
    pub min: u8,
    pub max: u8,
}

impl PercentStat {
    /// Exact CDR byte length (`4 + 4 + 1 + 1 + 1 = 11`, omitting trailing struct padding).
    pub const WIRE_LEN: usize = 11;

    pub fn validate(&self) -> DdsResult<()> {
        if self.mean > 100 || self.min > 100 || self.max > 100 {
            return Err(ReturnCode::BadParameter);
        }
        if self.count == 0 {
            if self.mean != 0 || self.min != 0 || self.max != 0 {
                return Err(ReturnCode::BadParameter);
            }
        } else if self.min > self.mean || self.mean > self.max {
            return Err(ReturnCode::BadParameter);
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        self.validate()?;
        w.write_u32(self.period_ms)?;
        w.write_u32(self.count)?;
        w.write_u8(self.mean)?;
        w.write_u8(self.min)?;
        w.write_u8(self.max)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let period_ms = r.read_u32()?;
        let count = r.read_u32()?;
        let mean = r.read_u8()?;
        let min = r.read_u8()?;
        let max = r.read_u8()?;
        let st = Self {
            period_ms,
            count,
            mean,
            min,
            max,
        };
        st.validate()?;
        Ok(st)
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct FloatStat {
    pub period_ms: u32,
    pub count: u32,
    pub mean: f32,
    pub min: f32,
    pub max: f32,
}

impl FloatStat {
    pub const WIRE_LEN: usize = 20;

    pub fn validate(&self) -> DdsResult<()> {
        if !self.mean.is_finite() || !self.min.is_finite() || !self.max.is_finite() {
            return Err(ReturnCode::BadParameter);
        }
        if self.count == 0 {
            if self.mean != 0.0 || self.min != 0.0 || self.max != 0.0 {
                return Err(ReturnCode::BadParameter);
            }
        } else if self.min > self.mean || self.mean > self.max {
            return Err(ReturnCode::BadParameter);
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut SliceWriter<'_>) -> DdsResult<()> {
        self.validate()?;
        w.write_u32(self.period_ms)?;
        w.write_u32(self.count)?;
        w.write_f32(self.mean)?;
        w.write_f32(self.min)?;
        w.write_f32(self.max)
    }

    pub fn decode(r: &mut SliceReader<'_>) -> DdsResult<Self> {
        let period_ms = r.read_u32()?;
        let count = r.read_u32()?;
        let mean = r.read_f32()?;
        let min = r.read_f32()?;
        let max = r.read_f32()?;
        let st = Self {
            period_ms,
            count,
            mean,
            min,
            max,
        };
        st.validate()?;
        Ok(st)
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct SendStat {
    pub samples_per_s: FloatStat,
    pub bytes_per_s: FloatStat,
}

#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct ReceiveStat {
    pub samples_per_s: FloatStat,
    pub bytes_per_s: FloatStat,
    pub latency_ms: FloatStat,
}

#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct NetworkUtilization {
    pub in_net_pkts: FloatStat,
    pub in_net_bytes: FloatStat,
    pub out_net_pkts: FloatStat,
    pub out_net_bytes: FloatStat,
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ProcessMemoryUtilization {
    pub resident_memory_bytes: u64,
    pub virtual_memory_bytes: u64,
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct HostPlatformResources {
    pub cpu_cores: u32,
    pub memory_bytes: u64,
}

#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct HostPlatformUtilization {
    pub cpu_percent: PercentStat,
    pub used_memory_percent: u8,
    pub network_usage: NetworkUtilization,
    pub uptime_sec: u32,
}

#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct ProcessPlatformUtilization {
    pub cpu_percent: PercentStat,
    pub memory_usage: ProcessMemoryUtilization,
    pub network_usage: NetworkUtilization,
    pub uptime_sec: u32,
}

/// Overflow-free online accumulator producing [`Int32Stat`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Int32StatAccumulator {
    pub period_ms: u32,
    pub count: u32,
    pub sum: i128,
    pub min: i32,
    pub max: i32,
}

impl Int32StatAccumulator {
    #[must_use]
    pub const fn new(period_ms: u32) -> Self {
        Self {
            period_ms,
            count: 0,
            sum: 0,
            min: 0,
            max: 0,
        }
    }

    /// Records a sample unless `count == u32::MAX` (freezing window state without drift).
    pub const fn record(&mut self, value: i32) {
        if self.count == u32::MAX {
            return;
        }
        if self.count == 0 {
            self.min = value;
            self.max = value;
        } else {
            if value < self.min {
                self.min = value;
            }
            if value > self.max {
                self.max = value;
            }
        }
        self.sum += value as i128;
        self.count += 1;
    }

    #[must_use]
    pub const fn snapshot(&self) -> Int32Stat {
        if self.count == 0 {
            return Int32Stat {
                period_ms: self.period_ms,
                count: 0,
                mean: 0,
                min: 0,
                max: 0,
            };
        }
        let raw_mean = self.sum / (self.count as i128);
        let lo = self.min as i128;
        let hi = self.max as i128;
        let clamped = if raw_mean < lo {
            lo
        } else if raw_mean > hi {
            hi
        } else {
            raw_mean
        };
        Int32Stat {
            period_ms: self.period_ms,
            count: self.count,
            mean: clamped as i32,
            min: self.min,
            max: self.max,
        }
    }
}

/// Bounded `[0, 100]` online accumulator producing [`PercentStat`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PercentStatAccumulator {
    pub period_ms: u32,
    pub count: u32,
    pub sum: u64,
    pub min: u8,
    pub max: u8,
}

impl PercentStatAccumulator {
    #[must_use]
    pub const fn new(period_ms: u32) -> Self {
        Self {
            period_ms,
            count: 0,
            sum: 0,
            min: 0,
            max: 0,
        }
    }

    pub const fn record(&mut self, pct: u8) -> DdsResult<()> {
        if pct > 100 {
            return Err(ReturnCode::BadParameter);
        }
        if self.count == u32::MAX {
            return Err(ReturnCode::OutOfResources);
        }
        if self.count == 0 {
            self.min = pct;
            self.max = pct;
        } else {
            if pct < self.min {
                self.min = pct;
            }
            if pct > self.max {
                self.max = pct;
            }
        }
        self.sum += pct as u64;
        self.count += 1;
        Ok(())
    }

    #[must_use]
    pub const fn snapshot(&self) -> PercentStat {
        if self.count == 0 {
            return PercentStat {
                period_ms: self.period_ms,
                count: 0,
                mean: 0,
                min: 0,
                max: 0,
            };
        }
        let raw_mean = self.sum / (self.count as u64);
        let lo = self.min as u64;
        let hi = self.max as u64;
        let clamped = if raw_mean < lo {
            lo
        } else if raw_mean > hi {
            hi
        } else {
            raw_mean
        };
        let bounded = if clamped > 100 { 100 } else { clamped };
        PercentStat {
            period_ms: self.period_ms,
            count: self.count,
            mean: bounded as u8,
            min: self.min,
            max: self.max,
        }
    }
}

/// Finite-checked online accumulator producing [`FloatStat`].
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct FloatStatAccumulator {
    pub period_ms: u32,
    pub count: u32,
    pub sum: f64,
    pub min: f32,
    pub max: f32,
}

impl FloatStatAccumulator {
    #[must_use]
    pub const fn new(period_ms: u32) -> Self {
        Self {
            period_ms,
            count: 0,
            sum: 0.0,
            min: 0.0,
            max: 0.0,
        }
    }

    pub fn record(&mut self, value: f32) -> DdsResult<()> {
        if !value.is_finite() {
            return Err(ReturnCode::BadParameter);
        }
        if self.count == u32::MAX {
            return Err(ReturnCode::OutOfResources);
        }
        if self.count == 0 {
            self.min = value;
            self.max = value;
        } else {
            if value < self.min {
                self.min = value;
            }
            if value > self.max {
                self.max = value;
            }
        }
        self.sum += f64::from(value);
        self.count += 1;
        Ok(())
    }

    #[must_use]
    pub fn snapshot(&self) -> FloatStat {
        if self.count == 0 {
            return FloatStat {
                period_ms: self.period_ms,
                count: 0,
                mean: 0.0,
                min: 0.0,
                max: 0.0,
            };
        }
        let raw = (self.sum / f64::from(self.count)) as f32;
        let mean = if raw.is_finite() {
            raw.clamp(self.min, self.max)
        } else {
            self.min
        };
        FloatStat {
            period_ms: self.period_ms,
            count: self.count,
            mean,
            min: self.min,
            max: self.max,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_accumulators_and_cdr_roundtrips() {
        let mut ia = Int32StatAccumulator::new(1000);
        assert_eq!(ia.snapshot().count, 0);
        ia.record(i32::MAX);
        ia.record(i32::MIN);
        ia.record(10);
        ia.record(20);
        ia.record(-5);
        let is = ia.snapshot();
        assert_eq!(is.count, 5);
        assert!(is.min <= is.mean && is.mean <= is.max);
        let mut ibuf = [0u8; Int32Stat::WIRE_LEN];
        is.encode(&mut SliceWriter::new(&mut ibuf, true)).unwrap();
        assert_eq!(
            Int32Stat::decode(&mut SliceReader::new(&ibuf, true)).unwrap(),
            is
        );

        let mut ia_sat = Int32StatAccumulator {
            period_ms: 1,
            count: u32::MAX,
            sum: 100 * (u32::MAX as i128),
            min: 100,
            max: 100,
        };
        ia_sat.record(i32::MIN); // frozen at u32::MAX
        assert_eq!(ia_sat.snapshot().mean, 100);

        let mut ia_lo = Int32StatAccumulator {
            period_ms: 1,
            count: 2,
            sum: -100,
            min: 0,
            max: 10,
        };
        assert_eq!(ia_lo.snapshot().mean, 0);
        ia_lo.sum = 100;
        assert_eq!(ia_lo.snapshot().mean, 10);

        let mut pa = PercentStatAccumulator::new(500);
        assert!(
            PercentStat {
                period_ms: 1,
                count: 1,
                mean: 100,
                min: 100,
                max: 100
            }
            .validate()
            .is_ok()
        );
        assert!(
            PercentStat {
                period_ms: 1,
                count: 2,
                mean: 99,
                min: 0,
                max: 100
            }
            .validate()
            .is_ok()
        );
        assert_eq!(
            PercentStat {
                period_ms: 1,
                count: 1,
                mean: 100,
                min: 100,
                max: 101
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(pa.snapshot().count, 0);
        assert_eq!(pa.record(101), Err(ReturnCode::BadParameter));
        pa.record(20).unwrap();
        pa.record(80).unwrap();
        pa.record(10).unwrap();
        let ps = pa.snapshot();
        assert_eq!(ps.mean, 36);
        let mut pbuf = [0u8; PercentStat::WIRE_LEN];
        ps.encode(&mut SliceWriter::new(&mut pbuf, false)).unwrap();
        assert_eq!(
            PercentStat::decode(&mut SliceReader::new(&pbuf, false)).unwrap(),
            ps
        );
        // Sequential HostPlatformUtilization field alignment without bogus 1-byte pad
        let mut hbuf = [0u8; PercentStat::WIRE_LEN + 1];
        {
            let mut w = SliceWriter::new(&mut hbuf, true);
            ps.encode(&mut w).unwrap();
            w.write_u8(77).unwrap();
            assert_eq!(w.position(), 12);
        }
        {
            let mut r = SliceReader::new(&hbuf, true);
            assert_eq!(PercentStat::decode(&mut r).unwrap(), ps);
            assert_eq!(r.read_u8().unwrap(), 77);
        }

        let mut pa_edge = PercentStatAccumulator {
            period_ms: 1,
            count: 2,
            sum: 0,
            min: 20,
            max: 40,
        };
        assert_eq!(pa_edge.snapshot().mean, 20);
        pa_edge.sum = 200;
        assert_eq!(pa_edge.snapshot().mean, 40);
        let mut pa_sat = PercentStatAccumulator {
            period_ms: 1,
            count: u32::MAX,
            sum: 100 * (u32::MAX as u64),
            min: 100,
            max: 100,
        };
        assert_eq!(pa_sat.record(50), Err(ReturnCode::OutOfResources));
        assert_eq!(pa_sat.snapshot().mean, 100);

        // Stat validation invariants on encode & decode
        for bad in [
            Int32Stat {
                period_ms: 1,
                count: 0,
                mean: 1,
                min: 0,
                max: 0,
            },
            Int32Stat {
                period_ms: 1,
                count: 2,
                mean: 50,
                min: 10,
                max: 20,
            },
        ] {
            assert_eq!(bad.validate(), Err(ReturnCode::BadParameter));
        }
        ia.record(i32::MAX); // hit value > self.max path
        assert_eq!(
            PercentStat {
                mean: 120,
                ..Default::default()
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            PercentStat {
                count: 0,
                mean: 0,
                min: 1,
                max: 1,
                ..Default::default()
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            PercentStat {
                count: 2,
                mean: 5,
                min: 10,
                max: 20,
                ..Default::default()
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            FloatStat {
                count: 0,
                min: 1.0,
                max: 1.0,
                ..Default::default()
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            FloatStat {
                count: 2,
                mean: 10.0,
                min: 1.0,
                max: 2.0,
                ..Default::default()
            }
            .validate(),
            Err(ReturnCode::BadParameter)
        );
        let mut fa_inf = FloatStatAccumulator::new(1);
        fa_inf.record(f32::MAX).unwrap();
        fa_inf.sum = f64::INFINITY;
        assert_eq!(fa_inf.snapshot().mean, f32::MAX);

        let mut fa = FloatStatAccumulator::new(250);
        assert_eq!(fa.snapshot().count, 0);
        assert_eq!(fa.record(f32::NAN), Err(ReturnCode::BadParameter));
        fa.record(2.0).unwrap();
        fa.record(6.0).unwrap();
        fa.record(1.0).unwrap();
        let fs = fa.snapshot();
        assert_eq!(fs.count, 3);
        assert_eq!(fs.min, 1.0);
        assert_eq!(fs.max, 6.0);
        let mut fbuf = [0u8; FloatStat::WIRE_LEN];
        fs.encode(&mut SliceWriter::new(&mut fbuf, true)).unwrap();
        assert_eq!(
            FloatStat::decode(&mut SliceReader::new(&fbuf, true)).unwrap(),
            fs
        );
        // Reject non-finite FloatStat on decode too
        let mut nan_wire = [0u8; FloatStat::WIRE_LEN];
        nan_wire[0..4].copy_from_slice(&1u32.to_le_bytes());
        nan_wire[4..8].copy_from_slice(&1u32.to_le_bytes());
        nan_wire[8..12].copy_from_slice(&f32::NAN.to_le_bytes());
        assert_eq!(
            FloatStat::decode(&mut SliceReader::new(&nan_wire, true)),
            Err(ReturnCode::BadParameter)
        );
        assert_eq!(
            FloatStat {
                mean: f32::INFINITY,
                ..Default::default()
            }
            .encode(&mut SliceWriter::new(&mut fbuf, true)),
            Err(ReturnCode::BadParameter)
        );
        let mut fa_sat = FloatStatAccumulator {
            period_ms: 1,
            count: u32::MAX,
            sum: 1.0,
            min: 1.0,
            max: 1.0,
        };
        assert_eq!(fa_sat.record(2.0), Err(ReturnCode::OutOfResources));

        let _ = (
            SendStat::default(),
            ReceiveStat::default(),
            HostPlatformResources::default(),
            HostPlatformUtilization::default(),
            ProcessPlatformUtilization::default(),
        );
    }
}

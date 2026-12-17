//! Five-field cron (`minute hour day-of-month month day-of-week`) on a time zone's clock:
//! numbers, `*`, ranges `a-b`, steps `*/n` and `a-b/n`, lists `a,b`. As in cron, when both
//! day fields are restricted a day matches either one. Sunday is 0 (or 7).

use jiff::{Span, Timestamp, ZonedDateTime, civil, tz::TimeZone};

#[derive(Debug, Clone, PartialEq)]
pub struct Cron {
    minutes: Vec<bool>,
    hours: Vec<bool>,
    days: Vec<bool>,
    months: Vec<bool>,
    weekdays: Vec<bool>,
    any_day: bool,
    any_weekday: bool,
}

impl Cron {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let fields: Vec<&str> = spec.split_whitespace().collect();
        let [m, h, dom, mon, dow] = fields[..] else {
            return Err(format!("cron {spec:?}: five fields, like \"0 22 * * *\" (minute hour day month weekday)"));
        };
        let mut weekdays = field(dow, 0, 7, "weekday")?;
        if weekdays[7] {
            weekdays[0] = true;
        }
        Ok(Self {
            minutes: field(m, 0, 59, "minute")?,
            hours: field(h, 0, 23, "hour")?,
            days: field(dom, 1, 31, "day")?,
            months: field(mon, 1, 12, "month")?,
            weekdays,
            any_day: dom == "*",
            any_weekday: dow == "*",
        })
    }

    fn matches(&self, t: &civil::DateTime) -> bool {
        let day = self.days[t.day() as usize];
        let weekday = self.weekdays[t.weekday().to_sunday_zero_offset() as usize];
        let day_ok = match (self.any_day, self.any_weekday) {
            (false, false) => day || weekday,
            _ => day && weekday,
        };
        self.minutes[t.minute() as usize] && self.hours[t.hour() as usize] && self.months[t.month() as usize] && day_ok
    }

    /// The first time after `after` it fires on `tz`'s clock; none within four years.
    pub fn next(&self, after: Timestamp, tz: &TimeZone) -> Option<Timestamp> {
        let start = after.to_zoned_datetime(tz.clone());
        let mut t = start.datetime().round(jiff::Unit::Minute).ok()?;
        if t <= start.datetime() {
            t = t.checked_add(Span::new().minutes(1)).ok()?;
        }
        // A minute at a time is plenty fast: at most ~2 million steps, usually a few hundred.
        for _ in 0..4 * 366 * 24 * 60 {
            if self.matches(&t) {
                // A wall time a DST change skips resolves forward, as cron daemons do.
                let z: ZonedDateTime = t.to_zoned_datetime(tz.clone()).ok()?;
                if z.timestamp() > after {
                    return Some(z.timestamp());
                }
            }
            t = t.checked_add(Span::new().minutes(1)).ok()?;
        }
        None
    }
}

fn field(spec: &str, lo: u32, hi: u32, what: &str) -> Result<Vec<bool>, String> {
    let mut on = vec![false; hi as usize + 1];
    let bad = || format!("cron {what} {spec:?}: use *, n, a-b, */n, a-b/n or lists of them ({lo}-{hi})");
    for part in spec.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, s.parse::<u32>().ok().filter(|s| *s > 0).ok_or_else(bad)?),
            None => (part, 1),
        };
        let (a, b) = match range {
            "*" => (lo, hi),
            r => match r.split_once('-') {
                Some((a, b)) => (a.parse().map_err(|_| bad())?, b.parse().map_err(|_| bad())?),
                None => {
                    let n: u32 = r.parse().map_err(|_| bad())?;
                    (n, if part.contains('/') { hi } else { n })
                }
            },
        };
        if a < lo || b > hi || a > b {
            return Err(bad());
        }
        for n in (a..=b).step_by(step as usize) {
            on[n as usize] = true;
        }
    }
    Ok(on)
}

#[cfg(test)]
mod tests {
    use jiff::{Timestamp, tz::TimeZone};

    use super::Cron;

    fn next(spec: &str, after: &str, tz: &str) -> String {
        let t: Timestamp = after.parse().unwrap();
        Cron::parse(spec).unwrap().next(t, &TimeZone::get(tz).unwrap()).unwrap().to_string()
    }

    #[test]
    fn cron_fires_on_the_zones_clock() {
        // 22:00 in Bogotá is 03:00 UTC the next day.
        assert_eq!(next("0 22 * * *", "2026-12-17T12:00:00Z", "America/Bogota"), "2026-12-18T03:00:00Z");
        assert_eq!(
            next("0 22 * * *", "2026-12-18T03:00:00Z", "America/Bogota"),
            "2026-12-19T03:00:00Z",
            "strictly after"
        );
        // Weekdays at 9:30; the 18th of December 2026 is a Friday.
        assert_eq!(next("30 9 * * 1-5", "2026-12-18T15:00:00Z", "America/Bogota"), "2026-12-21T14:30:00Z");
        assert_eq!(next("*/15 * * * *", "2026-12-18T15:01:10Z", "UTC"), "2026-12-18T15:15:00Z");
        // Day of month or Sunday, as cron reads two restricted day fields.
        assert_eq!(next("0 8 1 * 0", "2026-12-18T00:00:00Z", "UTC"), "2026-12-20T08:00:00Z");
        assert_eq!(next("0 8 1 * 7", "2026-12-21T00:00:00Z", "UTC"), "2026-12-27T08:00:00Z", "7 is Sunday too");
        for bad in ["0 22 * *", "60 * * * *", "* * 0 * *", "*/0 * * * *", "a * * * *", "5-1 * * * *"] {
            assert!(Cron::parse(bad).is_err(), "{bad}");
        }
    }
}

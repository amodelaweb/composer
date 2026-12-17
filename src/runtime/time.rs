//! `time` in snippets: QuickJS has no `Intl`, so time zones are done here, with the bundled
//! zone database. Instants travel as ISO strings in UTC (`2026-12-18T14:00:00Z`).

use jiff::{Span, Timestamp, ZonedDateTime, civil, tz::TimeZone};
use serde_json::{Value, json};

/// One `time.*` operation: `op` and its JSON arguments, answered with JSON or an error.
pub fn op(op: &str, a: &Value) -> Result<Value, String> {
    let s = |k: &str| a.get(k).and_then(Value::as_str);
    let zone = || -> Result<TimeZone, String> {
        let name = s("tz").ok_or("give a time zone, like \"America/Bogota\"")?;
        TimeZone::get(name).map_err(|_| format!("unknown time zone {name:?}"))
    };
    let at = || -> Result<ZonedDateTime, String> { Ok(instant(a.get("at"))?.to_zoned_datetime(zone()?)) };
    match op {
        // What an instant is on the wall clock of a zone.
        "zoned" => {
            let z = at()?;
            Ok(json!({
                "iso": z.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string(),
                "date": z.date().to_string(),
                "time": z.strftime("%H:%M").to_string(),
                "weekday": z.strftime("%A").to_string(),
                "offset": z.strftime("%:z").to_string(),
                "tz": s("tz"),
                "epochMs": z.timestamp().as_millisecond(),
            }))
        }
        // The instant of a wall-clock date and time in a zone.
        "at" => {
            let local = s("local").ok_or("give the local date and time, like \"2026-12-18 09:00\"")?;
            let dt = local
                .replace(' ', "T")
                .parse::<civil::DateTime>()
                .or_else(|_| local.parse::<civil::Date>().map(|d| d.to_datetime(civil::Time::midnight())))
                .map_err(|_| format!("{local:?} is not a local date and time like \"2026-12-18 09:00\""))?;
            let z = dt.to_zoned_datetime(zone()?).map_err(|e| e.to_string())?;
            Ok(json!(z.timestamp().to_string()))
        }
        // Calendar arithmetic on the zone's clock: a day is a day across a DST change.
        "add" => {
            let n = |k: &str| a.pointer(&format!("/span/{k}")).and_then(Value::as_i64).unwrap_or(0);
            let span = Span::new()
                .try_years(n("years"))
                .and_then(|x| x.try_months(n("months")))
                .and_then(|x| x.try_weeks(n("weeks")))
                .and_then(|x| x.try_days(n("days")))
                .and_then(|x| x.try_hours(n("hours")))
                .and_then(|x| x.try_minutes(n("minutes")))
                .map_err(|e| e.to_string())?;
            let z = at()?.checked_add(span).map_err(|e| e.to_string())?;
            Ok(json!(z.timestamp().to_string()))
        }
        "startOf" => {
            let z = at()?;
            let start = match s("unit") {
                Some("day") => z.start_of_day(),
                Some("week") => {
                    let back = i64::from(z.date().weekday().to_monday_zero_offset());
                    z.checked_sub(Span::new().days(back)).and_then(|w| w.start_of_day())
                }
                Some("month") => z.first_of_month().and_then(|m| m.start_of_day()),
                other => return Err(format!("unit must be day, week (from Monday) or month, not {other:?}")),
            }
            .map_err(|e| e.to_string())?;
            Ok(json!(start.timestamp().to_string()))
        }
        "format" => {
            let pattern = s("format").unwrap_or("%Y-%m-%d %H:%M");
            Ok(json!(at()?.strftime(pattern).to_string()))
        }
        other => Err(format!("time.{other} does not exist")),
    }
}

/// An ISO instant (with `Z` or an offset) or epoch milliseconds; none means now.
fn instant(v: Option<&Value>) -> Result<Timestamp, String> {
    match v {
        None | Some(Value::Null) => Ok(Timestamp::now()),
        Some(Value::Number(n)) => n
            .as_i64()
            .and_then(|ms| Timestamp::from_millisecond(ms).ok())
            .ok_or_else(|| format!("{n} is not a time in milliseconds")),
        Some(Value::String(s)) => s.parse::<Timestamp>().map_err(|_| {
            format!("{s:?} is not an instant: give one with Z or an offset, or turn a local time into one with time.at")
        }),
        Some(other) => Err(format!("{other} is not a time")),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::op;

    #[test]
    fn zones_convert_both_ways_and_count_days_on_the_local_clock() {
        let bogota = op("zoned", &json!({"at": "2026-12-18T14:00:00Z", "tz": "America/Bogota"})).unwrap();
        assert_eq!(
            (bogota["iso"].clone(), bogota["weekday"].clone(), bogota["time"].clone()),
            (json!("2026-12-18T09:00:00-05:00"), json!("Friday"), json!("09:00"))
        );
        assert_eq!(
            op("at", &json!({"local": "2026-12-18 09:00", "tz": "America/Bogota"})).unwrap(),
            "2026-12-18T14:00:00Z"
        );
        assert_eq!(op("at", &json!({"local": "2026-12-18", "tz": "Europe/Madrid"})).unwrap(), "2026-12-17T23:00:00Z");
        // New York springs forward on 2026-03-08: one day later is still 09:00 there, 23 hours on.
        let next =
            op("add", &json!({"at": "2026-03-07T14:00:00Z", "tz": "America/New_York", "span": {"days": 1}})).unwrap();
        assert_eq!(next, "2026-03-08T13:00:00Z");
        let monday =
            op("startOf", &json!({"at": "2026-12-18T14:00:00Z", "tz": "America/Bogota", "unit": "week"})).unwrap();
        assert_eq!(monday, "2026-12-14T05:00:00Z");
        assert_eq!(op("format", &json!({"at": 0, "tz": "UTC", "format": "%d/%m/%Y"})).unwrap(), "01/01/1970");
        assert!(op("zoned", &json!({"tz": "Mars/Base"})).unwrap_err().contains("unknown time zone"));
        assert!(op("zoned", &json!({"at": "2026-12-18 09:00", "tz": "UTC"})).unwrap_err().contains("time.at"));
    }
}

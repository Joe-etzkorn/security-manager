//! Calendar dates without a time of day, used for support windows and data-file validity.
//!
//! Warden only needs whole days in UTC, so this small type replaces a date-time dependency.

use core::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds in a day; leap seconds do not exist in Unix time.
pub(crate) const SECONDS_PER_DAY: u64 = 86_400;

/// A day in the proleptic Gregorian calendar. Values compare chronologically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDate {
    // Field order matters: the derived ordering compares year, then month, then day.
    pub(crate) year: i32,
    pub(crate) month: u8,
    pub(crate) day: u8,
}

impl CivilDate {
    /// Returns the date, or `None` when the month or the day does not exist (including
    /// 29 February in a common year).
    #[must_use]
    pub const fn new(year: i32, month: u8, day: u8) -> Option<Self> {
        if month == 0 || month > 12 || day == 0 || day > days_in_month(year, month) {
            return None;
        }
        Some(Self { year, month, day })
    }

    /// The year.
    #[must_use]
    pub const fn year(self) -> i32 {
        self.year
    }

    /// The month, from 1 to 12.
    #[must_use]
    pub const fn month(self) -> u8 {
        self.month
    }

    /// The day of the month, from 1 to 31.
    #[must_use]
    pub const fn day(self) -> u8 {
        self.day
    }

    /// Converts a number of days since 1970-01-01 into a date, or returns `None` when the
    /// year does not fit an `i32`.
    ///
    /// This is the `civil_from_days` algorithm by Howard Hinnant ("chrono-Compatible
    /// Low-Level Date Algorithms"), which is exact over the whole range.
    #[must_use]
    pub fn from_unix_days(days: i64) -> Option<Self> {
        // Count from 0000-03-01 so that the leap day is the last day of each computed year.
        let z = days.checked_add(719_468)?;
        let era = z.div_euclid(146_097);
        let day_of_era = z.rem_euclid(146_097); // 0..=146_096
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365; // 0..=399
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100); // 0..=365
        let month_index = (5 * day_of_year + 2) / 153; // 0..=11, starting in March
        let day = day_of_year - (153 * month_index + 2) / 5 + 1; // 1..=31
        let month = if month_index < 10 {
            month_index + 3
        } else {
            month_index - 9
        }; // 1..=12
        let year = era
            .checked_mul(400)?
            .checked_add(year_of_era)?
            .checked_add(i64::from(month <= 2))?;
        Self::new(
            i32::try_from(year).ok()?,
            u8::try_from(month).ok()?,
            u8::try_from(day).ok()?,
        )
    }

    /// The UTC date of `time`, or `None` for times before 1970-01-01.
    #[must_use]
    pub fn from_system_time(time: SystemTime) -> Option<Self> {
        let seconds = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
        Self::from_unix_days(i64::try_from(seconds / SECONDS_PER_DAY).ok()?)
    }
}

impl fmt::Display for CivilDate {
    /// Writes the ISO 8601 form, such as `2027-10-12`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Gregorian leap-year rule.
const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Number of days in `month` of `year`, or 0 for a month outside 1 to 12.
const fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::time::Duration;

    fn date(year: i32, month: u8, day: u8) -> CivilDate {
        CivilDate::new(year, month, day).expect("valid test date")
    }

    #[test]
    fn rejects_dates_that_do_not_exist() {
        assert_eq!(CivilDate::new(2026, 0, 1), None);
        assert_eq!(CivilDate::new(2026, 13, 1), None);
        assert_eq!(CivilDate::new(2026, 1, 0), None);
        assert_eq!(CivilDate::new(2026, 4, 31), None);
        assert_eq!(CivilDate::new(2026, 2, 29), None);
        assert_eq!(CivilDate::new(2100, 2, 29), None);
    }

    #[test]
    fn accepts_leap_days_of_leap_years() {
        assert!(CivilDate::new(2024, 2, 29).is_some());
        assert!(CivilDate::new(2000, 2, 29).is_some());
    }

    #[test]
    fn converts_reference_day_counts() {
        // Reference values computed independently with Python's datetime module.
        let cases = [
            (0, date(1970, 1, 1)),
            (-1, date(1969, 12, 31)),
            (11_016, date(2000, 2, 29)),
            (11_017, date(2000, 3, 1)),
            (20_801, date(2026, 12, 14)),
            (21_103, date(2027, 10, 12)),
            (47_540, date(2100, 2, 28)),
            (47_541, date(2100, 3, 1)),
            (-135_080, date(1600, 3, 1)),
            (2_932_896, date(9999, 12, 31)),
        ];
        for (days, expected) in cases {
            assert_eq!(
                CivilDate::from_unix_days(days),
                Some(expected),
                "day {days}"
            );
        }
    }

    #[test]
    fn out_of_range_day_counts_are_rejected() {
        assert_eq!(CivilDate::from_unix_days(i64::MAX), None);
        assert_eq!(CivilDate::from_unix_days(i64::MIN), None);
    }

    #[test]
    fn system_time_maps_to_its_utc_day() {
        let last_second = UNIX_EPOCH + Duration::from_secs(20_801 * SECONDS_PER_DAY + 86_399);
        assert_eq!(
            CivilDate::from_system_time(last_second),
            Some(date(2026, 12, 14))
        );
        let before_epoch = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(CivilDate::from_system_time(before_epoch), None);
    }

    #[test]
    fn displays_iso_8601() {
        assert_eq!(date(2027, 10, 12).to_string(), "2027-10-12");
        assert_eq!(date(987, 1, 2).to_string(), "0987-01-02");
    }

    #[test]
    fn orders_chronologically() {
        assert!(date(2027, 10, 12) < date(2027, 10, 13));
        assert!(date(2027, 9, 30) < date(2027, 10, 1));
        assert!(date(2026, 12, 31) < date(2027, 1, 1));
    }

    /// Independent oracle: the calendar day after `d`.
    fn next_day(d: CivilDate) -> CivilDate {
        if d.day < days_in_month(d.year, d.month) {
            date(d.year, d.month, d.day + 1)
        } else if d.month < 12 {
            date(d.year, d.month + 1, 1)
        } else {
            date(d.year + 1, 1, 1)
        }
    }

    proptest! {
        #[test]
        fn consecutive_day_counts_are_consecutive_dates(days in -1_000_000i64..1_000_000) {
            let today = CivilDate::from_unix_days(days).expect("in range");
            let tomorrow = CivilDate::from_unix_days(days + 1).expect("in range");
            prop_assert_eq!(next_day(today), tomorrow);
            prop_assert!(today < tomorrow);
        }
    }
}

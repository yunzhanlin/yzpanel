package core

import "time"

// A monthly wall-clock slot occurs once: the first instant when a repeated
// minute exists, or the first valid minute after a DST gap on the same date.
// An absent civil date is skipped, just like a short month's absent 29/30/31.
func resolveMonthlyLocalTime(year int, month time.Month, day, hour, minute int, loc *time.Location) (time.Time, bool) {
	wanted := time.Date(year, month, day, hour, minute, 0, 0, time.UTC)
	offsets := map[int]struct{}{}
	end := wanted.Add(48 * time.Hour)
	for cursor, transitions := wanted.Add(-48*time.Hour), 0; !cursor.After(end) && transitions < 16; transitions++ {
		inZone := cursor.In(loc)
		_, offset := inZone.Zone()
		offsets[offset] = struct{}{}
		_, bound := inZone.ZoneBounds()
		if bound.IsZero() || !bound.After(cursor) {
			break
		}
		cursor = bound
	}
	for wall := wanted; wall.Day() == day; wall = wall.Add(time.Minute) {
		var earliest time.Time
		for offset := range offsets {
			candidate := wall.Add(-time.Duration(offset) * time.Second)
			local := candidate.In(loc)
			if local.Year() == year && local.Month() == month && local.Day() == day && local.Hour() == wall.Hour() && local.Minute() == wall.Minute() && (earliest.IsZero() || candidate.Before(earliest)) {
				earliest = candidate
			}
		}
		if !earliest.IsZero() {
			return earliest, true
		}
	}
	return time.Time{}, false
}

package profiles

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Schedule is public metadata. The URL stays inside the encrypted source.
type Schedule struct {
	Usage               Usage
	Failure             string
	Follow              bool
	Hours, ServerHours  int
	Updated, RetryAfter int64
}

func failureKind(err error) string {
	switch {
	case errors.Is(err, errSelected):
		return "selection"
	case errors.Is(err, ErrSubscriptionRateLimit):
		return "rate"
	case errors.Is(err, ErrSubscriptionTimeout):
		return "timeout"
	case errors.Is(err, ErrSubscriptionTLS):
		return "certificate"
	case errors.Is(err, ErrSubscriptionFormat):
		return "format"
	default:
		return "other"
	}
}

func (s Schedule) Due(now time.Time) bool {
	if now.Unix() < s.RetryAfter {
		return false
	}
	hours := s.Hours
	if s.Follow {
		// An old catalog has never recorded the server's interval. Ask once.
		if s.Updated == 0 {
			return true
		}
		hours = s.ServerHours
	}
	return hours > 0 && now.Unix() >= s.Updated+int64(hours)*3600
}

type subscriptionUpdate struct {
	companion []byte
	group     *string
	expected  []byte
	schedule  Schedule
}

func SetSchedule(path, name string, follow bool, hours int) error {
	return SetSubscription(path, name, follow, hours, nil)
}
func SetSubscription(path, name string, follow bool, hours int, group *string) error {
	if hours < 0 || hours > 8760 {
		return errors.New("invalid subscription interval")
	}
	return changeSchedule(path, name, nil, group, func(s *Schedule) { s.Follow = follow; s.Hours = hours })
}

var ErrSourceTaken = errors.New("source name already in use")

func SubscriptionURL(path, name string) (string, error) {
	c, err := read(path)
	if err != nil {
		return "", err
	}
	address := c.sources[name].URL
	if address == "" {
		return "", errMissing
	}
	return address, nil
}

func EditSubscription(path, original, name, address string, follow bool, hours int, group string) error {
	if !ValidSubscriptionName(name) || hours < 0 || hours > 8760 {
		return errors.New("invalid subscription settings")
	}
	address = strings.TrimSpace(address)
	if address != "" && !ValidSubscriptionURL(address) {
		return ErrSubscriptionURL
	}
	return updateSubscription(path, original, name, nil, &group, func(src *source) {
		if address != "" && address != src.URL {
			// Keep the current servers until the new feed refreshes successfully.
			src.URL = address
			src.Schedule = Schedule{}
		}
		src.Schedule.Follow = follow
		src.Schedule.Hours = hours
	})
}

func changeSchedule(path, name string, expected []byte, group *string, edit func(*Schedule)) error {
	return updateSubscription(path, name, name, expected, group, func(src *source) { edit(&src.Schedule) })
}

func updateSubscription(path, original, name string, expected []byte, group *string, edit func(*source)) error {
	return write(path, func(d db, c catalog) error {
		src := c.sources[original]
		if src.URL == "" {
			return errors.New("unknown subscription")
		}
		if name != original {
			for key := range c.sources {
				if key != original && strings.EqualFold(key, name) {
					return ErrSourceTaken
				}
			}
			// The source name is part of the DPAPI entropy. Re-encrypt under
			// the new key in the same transaction, preserving all server IDs.
			if err := d.exec("DELETE FROM zakop_catalog_v1 WHERE name=?", nil, []byte(original)); err != nil {
				return err
			}
			delete(c.groups.Defaults, original)
		}
		if expected != nil {
			prev, _ := json.Marshal(src)
			defer clear(prev)
			if string(prev) != string(expected) {
				return errors.New("source changed while downloading")
			}
		}
		if group != nil {
			if err := c.groups.assign(name, *group); err != nil {
				return err
			}
		}
		edit(&src)
		raw, e := json.Marshal(src)
		if e != nil {
			return e
		}
		defer clear(raw)
		return d.put(name, raw)
	})
}

// PrepareRefresh downloads without holding the desktop control lock.
// A zero dueAt requests a manual refresh independent of the schedule.
func PrepareRefresh(ctx context.Context, path, name string, dueAt time.Time) func() error {
	return prepareRefresh(ctx, path, name, subscriptionClient(), dueAt)
}

func prepareRefresh(ctx context.Context, path, name string, client *http.Client, dueAt time.Time) func() error {
	c, e := read(path)
	if e != nil {
		return func() error { return e }
	}
	old := c.sources[name]
	if old.URL == "" {
		return func() error { return errors.New("no such subscription") }
	}
	scheduled := !dueAt.IsZero()
	if scheduled && !old.Schedule.Due(dueAt) {
		return func() error { return nil }
	}
	expected, _ := json.Marshal(old)
	u := subscriptionUpdate{expected: expected, schedule: old.Schedule}
	raw, err := u.download(ctx, client, old.URL)
	return func() error {
		defer clear(expected)
		defer clear(u.companion)
		defer clear(raw)
		if errors.Is(ctx.Err(), context.Canceled) {
			return ctx.Err()
		}
		if err == nil {
			err = replace(path, name, old.URL, raw, &u)
		}
		if err != nil && (scheduled || errors.Is(err, ErrSubscriptionRateLimit)) {
			delay := 15 * time.Minute
			if errors.Is(err, ErrSubscriptionRateLimit) || errors.Is(err, errSelected) {
				delay = time.Hour
			}
			_ = changeSchedule(path, name, expected, nil, func(s *Schedule) {
				s.RetryAfter = time.Now().Add(delay).Unix()
				s.Failure = failureKind(err)
			})
		}
		return err
	}
}

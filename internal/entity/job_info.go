package entity

import "time"

type JobInfo struct {
	ID       uint32
	Caption  string
	Interval string
	LastRun  time.Time
}

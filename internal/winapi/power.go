package winapi

// Power is the power state of the computer (see PowerStatus).
type Power struct {
	ACKnown   bool // the mains state is known
	OnAC      bool // powered from the mains
	NoBattery bool // no battery (and no USB UPS)
	Low       bool // battery low
	Critical  bool // battery critical
	Percent   int  // charge, -1 = unknown
	Seconds   int  // estimated time on battery, -1 = unknown (charging / on mains)
}

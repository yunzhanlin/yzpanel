package core

type ApacheTuning struct {
	Timeout   int  `json:"timeout"`
	KeepAlive bool `json:"keep_alive"`
	Idle      int  `json:"idle"`
	Requests  int  `json:"requests"`
	Workers   int  `json:"workers"`
}

func (p ApacheTuning) Valid() bool {
	return p.Timeout >= 1 && p.Timeout <= 600 && p.Idle >= 1 && p.Idle <= 60 && p.Requests >= 1 && p.Requests <= 10000 && p.Workers >= 25 && p.Workers <= 400 && p.Workers%25 == 0
}

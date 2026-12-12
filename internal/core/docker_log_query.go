package core

import (
	"errors"
	"net/url"
	"strconv"
)

type DockerLogQuery struct {
	Since int64 `json:"since"`
	Until int64 `json:"until"`
	Tail  int64 `json:"tail"`
}

func ParseDockerLogQuery(raw string) (DockerLogQuery, error) {
	query := DockerLogQuery{Tail: 200}
	filters, err := url.ParseQuery(raw)
	if err != nil || len(raw) > 120 {
		return query, errors.New("容器日志查询参数无效")
	}
	for key, values := range filters {
		if len(values) != 1 || len(values[0]) > 12 {
			return query, errors.New("容器日志筛选参数无效")
		}
		number, err := strconv.ParseInt(values[0], 10, 64)
		if err != nil || number < 1 || values[0] != strconv.FormatInt(number, 10) {
			return query, errors.New("容器日志筛选参数无效")
		}
		switch key {
		case "since":
			query.Since = number
		case "until":
			query.Until = number
		case "tail":
			query.Tail = number
		default:
			return query, errors.New("容器日志筛选参数无效")
		}
	}
	if query.Since > 253402300799 || query.Until > 253402300799 ||
		query.Tail > 200 || query.Until != 0 && query.Since >= query.Until {
		return query, errors.New("容器日志时间范围或行数无效")
	}
	return query, nil
}

func (q DockerLogQuery) Values() url.Values {
	values := url.Values{"tail": {strconv.FormatInt(q.Tail, 10)}}
	if q.Since != 0 {
		values.Set("since", strconv.FormatInt(q.Since, 10))
	}
	if q.Until != 0 {
		values.Set("until", strconv.FormatInt(q.Until, 10))
	}
	return values
}

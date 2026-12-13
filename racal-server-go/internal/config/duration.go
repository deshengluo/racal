package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// parseDuration 按 Spring Boot 的 Duration 规则解析配置值：
// 纯数字按毫秒处理，简单写法支持 ns/us/ms/s/m/h/d，也支持 ISO-8601 的 PT... 形式。
func parseDuration(text string) (time.Duration, error) {
	value := strings.TrimSpace(text)
	if value == "" {
		return 0, fmt.Errorf("duration must not be empty")
	}
	if strings.HasPrefix(value, "P") || strings.HasPrefix(value, "p") ||
		strings.HasPrefix(value, "+P") || strings.HasPrefix(value, "+p") ||
		strings.HasPrefix(value, "-P") || strings.HasPrefix(value, "-p") {
		return parseISODuration(value)
	}

	// 找到数字和单位的边界。
	index := 0
	if value[0] == '+' || value[0] == '-' {
		index++
	}
	start := index
	for index < len(value) && value[index] >= '0' && value[index] <= '9' {
		index++
	}
	if index == start {
		return 0, fmt.Errorf("invalid duration")
	}
	number, err := strconv.ParseInt(value[:index], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid duration")
	}
	unit := strings.ToLower(value[index:])
	var multiplier time.Duration
	switch unit {
	case "ns":
		multiplier = time.Nanosecond
	case "us", "µs":
		multiplier = time.Microsecond
	case "", "ms":
		multiplier = time.Millisecond
	case "s":
		multiplier = time.Second
	case "m":
		multiplier = time.Minute
	case "h":
		multiplier = time.Hour
	case "d":
		multiplier = 24 * time.Hour
	default:
		return 0, fmt.Errorf("invalid duration unit")
	}
	if number > int64((1<<63-1)/multiplier) || number < int64((-1<<63)/multiplier) {
		return 0, fmt.Errorf("duration overflows")
	}
	return time.Duration(number) * multiplier, nil
}

// parseISODuration 解析 ISO-8601 时长，例如 PT60S、PT1M30S、P1DT2H。
func parseISODuration(text string) (time.Duration, error) {
	negative := false
	value := text
	switch value[0] {
	case '+':
		value = value[1:]
	case '-':
		negative = true
		value = value[1:]
	}
	if len(value) == 0 || (value[0] != 'P' && value[0] != 'p') {
		return 0, fmt.Errorf("invalid ISO-8601 duration")
	}
	value = value[1:]
	var total time.Duration
	inTime := false
	seen := false
	for len(value) > 0 {
		if value[0] == 'T' || value[0] == 't' {
			inTime = true
			value = value[1:]
			continue
		}
		start := 0
		for start < len(value) && (value[start] >= '0' && value[start] <= '9' || value[start] == '.') {
			start++
		}
		if start == 0 || start == len(value) {
			return 0, fmt.Errorf("invalid ISO-8601 duration")
		}
		number, err := strconv.ParseFloat(value[:start], 64)
		if err != nil {
			return 0, fmt.Errorf("invalid ISO-8601 duration")
		}
		unit := value[start]
		value = value[start+1:]
		var multiplier time.Duration
		switch {
		case !inTime && (unit == 'D' || unit == 'd'):
			multiplier = 24 * time.Hour
		case inTime && (unit == 'H' || unit == 'h'):
			multiplier = time.Hour
		case inTime && (unit == 'M' || unit == 'm'):
			multiplier = time.Minute
		case inTime && (unit == 'S' || unit == 's'):
			multiplier = time.Second
		default:
			return 0, fmt.Errorf("invalid ISO-8601 duration")
		}
		total += time.Duration(number * float64(multiplier))
		seen = true
	}
	if !seen {
		return 0, fmt.Errorf("invalid ISO-8601 duration")
	}
	if negative {
		total = -total
	}
	return total, nil
}

// parseBoolean 兼容 Spring 的布尔值转换：true/false、yes/no、on/off、1/0。
func parseBoolean(text string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(text)) {
	case "true", "yes", "on", "1":
		return true, nil
	case "false", "no", "off", "0":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value")
	}
}

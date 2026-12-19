package models

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
)

// PasskeyTransports stores the browser's transport hints as a JSON list.
// SQL NULL identifies older records that have no separate metadata.
type PasskeyTransports []string

func (t PasskeyTransports) Value() (driver.Value, error) {
	if t == nil {
		return nil, nil
	}
	raw, err := json.Marshal(t)
	return string(raw), err
}

func (t *PasskeyTransports) Scan(src any) error {
	switch value := src.(type) {
	case nil:
		*t = nil
		return nil
	case string:
		return json.Unmarshal([]byte(value), t)
	case []byte:
		return json.Unmarshal(value, t)
	default:
		return errors.New("invalid passkey transports")
	}
}

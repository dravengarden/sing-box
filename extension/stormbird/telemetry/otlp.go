package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing/common/json/badoption"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	defaultOTLPTimeout    = 10 * time.Second
	defaultOTLPRetryLimit = time.Minute
	minOTLPSpoolBytes     = 1 << 20

	otlpLogsPath     = "/v1/logs"
	otlpMaxReplyRead = 64 << 10
	maxSocketPath    = 103 // The least that a supported system permits.

	// Vela keeps only the latest record of each key, in queries and in views, so
	// a repeated request cannot make a record count twice. Other collectors see
	// an ordinary attribute.
	uidAttribute = "log.record.uid"
	keyAttribute = "vela.key"
)

// OTLPOptions selects delivery to an OTLP/HTTP log collector on this host.
// Without it a store writes the local LogFs files.
type OTLPOptions struct {
	// Endpoint is unix:///absolute/socket or http://<loopback IP>:<port>.
	Endpoint string `json:"endpoint"`
	// Timeout bounds one request.
	Timeout badoption.Duration `json:"timeout,omitempty"`
	// MaxRetryInterval bounds the pause between attempts.
	MaxRetryInterval badoption.Duration `json:"max_retry_interval,omitempty"`
}

// EqualOTLP compares optional delivery settings by value.
func EqualOTLP(a, b *OTLPOptions) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// ValidateOTLP checks delivery settings without touching disk or network.
// maxBytes is the configured disk budget, which bounds the spool.
func ValidateOTLP(options OTLPOptions, maxBytes uint64) error {
	_, err := newCollector(options)
	if err != nil {
		return err
	}
	if maxBytes != 0 && maxBytes < minOTLPSpoolBytes {
		return fmt.Errorf("telemetry max_bytes must be >= %d with otlp", minOTLPSpoolBytes)
	}
	return nil
}

// collector sends one batch at a time to an OTLP/HTTP endpoint.
type collector struct {
	url        string
	client     *http.Client
	retryLimit time.Duration
}

func newCollector(options OTLPOptions) (*collector, error) {
	if options.Timeout < 0 || options.MaxRetryInterval < 0 {
		return nil, errors.New("telemetry otlp durations must not be negative")
	}
	timeout := time.Duration(options.Timeout)
	if timeout == 0 {
		timeout = defaultOTLPTimeout
	}
	retryLimit := time.Duration(options.MaxRetryInterval)
	if retryLimit == 0 {
		retryLimit = defaultOTLPRetryLimit
	}
	u, err := url.Parse(options.Endpoint)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("invalid telemetry otlp endpoint")
	}
	// No Proxy: a request must never follow the environment off this host.
	transport := &http.Transport{MaxIdleConns: 1, IdleConnTimeout: time.Minute}
	target := "http://localhost" + otlpLogsPath
	switch u.Scheme {
	case "unix":
		if u.Host != "" || !strings.HasPrefix(u.Path, "/") || strings.HasSuffix(u.Path, "/") || len(u.Path) > maxSocketPath {
			return nil, errors.New("telemetry otlp unix endpoint must be unix:///absolute/socket")
		}
		socket := u.Path
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}
	case "http":
		address, addressErr := netip.ParseAddrPort(u.Host)
		if addressErr != nil || !address.Addr().IsLoopback() || address.Port() == 0 || strings.Trim(u.Path, "/") != "" {
			return nil, errors.New("telemetry otlp http endpoint must be http://<loopback IP>:<port>")
		}
		target = "http://" + u.Host + otlpLogsPath
	default:
		return nil, errors.New("telemetry otlp endpoint must use unix or loopback http")
	}
	return &collector{
		url: target,
		client: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		retryLimit: retryLimit,
	}, nil
}

// refusedError says that the collector will not take this batch as it is.
// Smaller batches may pass, and a single record never will.
type refusedError struct{ reason string }

func (e *refusedError) Error() string { return "collector refused the batch: " + e.reason }

// retryError is any failure that another attempt can get right.
type retryError struct {
	reason string
	status int
	after  time.Duration
}

func (e *retryError) Error() string { return e.reason }

// send returns nil once the collector has answered for every record.
func (c *collector) send(body []byte) error {
	response, err := c.client.Post(c.url, "application/x-protobuf", bytes.NewReader(body))
	if err != nil {
		return &retryError{reason: err.Error()}
	}
	defer response.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(response.Body, otlpMaxReplyRead))
	switch response.StatusCode {
	case http.StatusOK:
		if err != nil {
			return &retryError{reason: err.Error()}
		}
		rejected, parseErr := rejectedRecords(reply)
		if parseErr != nil {
			return &retryError{reason: "collector sent an invalid reply"}
		}
		if rejected > 0 {
			return &refusedError{reason: strconv.FormatInt(rejected, 10) + " records rejected"}
		}
		return nil
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return &refusedError{reason: response.Status}
	default:
		after, _ := strconv.ParseUint(response.Header.Get("Retry-After"), 10, 16)
		return &retryError{
			reason: response.Status,
			status: response.StatusCode,
			after:  time.Duration(after) * time.Second,
		}
	}
}

// rejectedRecords reads partial_success.rejected_log_records.
func rejectedRecords(reply []byte) (int64, error) {
	var rejected int64
	err := eachField(reply, func(number protowire.Number, kind protowire.Type, value []byte) error {
		if number != 1 || kind != protowire.BytesType {
			return nil
		}
		partial, n := protowire.ConsumeBytes(value)
		if n < 0 {
			return protowire.ParseError(n)
		}
		return eachField(partial, func(number protowire.Number, kind protowire.Type, value []byte) error {
			if number == 1 && kind == protowire.VarintType {
				count, n := protowire.ConsumeVarint(value)
				if n < 0 {
					return protowire.ParseError(n)
				}
				rejected = int64(count)
			}
			return nil
		})
	})
	return rejected, err
}

func eachField(message []byte, visit func(protowire.Number, protowire.Type, []byte) error) error {
	for len(message) > 0 {
		number, kind, n := protowire.ConsumeTag(message)
		if n < 0 {
			return protowire.ParseError(n)
		}
		message = message[n:]
		size := protowire.ConsumeFieldValue(number, kind, message)
		if size < 0 {
			return protowire.ParseError(size)
		}
		if err := visit(number, kind, message[:size]); err != nil {
			return err
		}
		message = message[size:]
	}
	return nil
}

// spooledRecord is one encoded OTLP LogRecord and the service it belongs to.
type spooledRecord struct {
	service string
	log     []byte
}

// exportRequest encodes an ExportLogsServiceRequest.
func exportRequest(scope string, records []spooledRecord) []byte {
	var request []byte
	for len(records) > 0 {
		service := records[0].service
		scopeLogs := appendMessage(nil, 1, appendText(nil, 1, scope))
		for len(records) > 0 && records[0].service == service {
			scopeLogs = appendMessage(scopeLogs, 2, records[0].log)
			records = records[1:]
		}
		attribute := appendKeyValue(nil, "service.name", appendText(nil, 1, service))
		resourceLogs := appendMessage(nil, 1, appendMessage(nil, 1, attribute))
		resourceLogs = appendMessage(resourceLogs, 2, scopeLogs)
		request = appendMessage(request, 1, resourceLogs)
	}
	return request
}

// OpenTelemetry severity numbers of the levels in Record.
var severityNumbers = map[string]uint64{
	"trace": 1, "debug": 5, "info": 9, "warning": 13, "error": 17, "critical": 21,
}

// encodeLogRecord encodes an OTLP LogRecord. The code is the event name, the
// message is the body, and each field is an attribute of the same name.
func encodeLogRecord(rec Record, uid string) ([]byte, error) {
	message := protowire.AppendTag(nil, 1, protowire.Fixed64Type)
	message = protowire.AppendFixed64(message, rec.TsMs*uint64(time.Millisecond))
	severity, known := severityNumbers[rec.Level]
	if !known {
		severity = severityNumbers["info"]
	}
	message = protowire.AppendTag(message, 2, protowire.VarintType)
	message = protowire.AppendVarint(message, severity)
	if !known {
		message = appendText(message, 3, rec.Level)
	}
	message = appendMessage(message, 5, appendText(nil, 1, rec.Msg))
	if len(rec.Fields) > 0 {
		// Through JSON, so that numbers, structs and nested values have the same
		// types as in the LogFs files.
		raw, err := json.Marshal(rec.Fields)
		if err != nil {
			return nil, err
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if _, err = decoder.Token(); err != nil {
			return nil, err
		}
		message, err = appendObject(message, 6, decoder)
		if err != nil {
			return nil, err
		}
	}
	for _, extra := range [][2]string{{"record.id", rec.ID}, {"record.trace_id", rec.TraceID}, {uidAttribute, uid}, {keyAttribute, uid}} {
		if extra[1] != "" {
			message = appendMessage(message, 6, appendKeyValue(nil, extra[0], appendText(nil, 1, extra[1])))
		}
	}
	if rec.Code != "" {
		message = appendText(message, 12, rec.Code)
	}
	return message, nil
}

// appendObject writes the members of an object whose "{" is already read, each
// as a KeyValue in the given field.
func appendObject(message []byte, field protowire.Number, decoder *json.Decoder) ([]byte, error) {
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		value, err := anyValue(decoder)
		if err != nil {
			return nil, err
		}
		message = appendMessage(message, field, appendKeyValue(nil, key.(string), value))
	}
	_, err := decoder.Token()
	return message, err
}

func anyValue(decoder *json.Decoder) ([]byte, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch value := token.(type) {
	case bool:
		return protowire.AppendVarint(protowire.AppendTag(nil, 2, protowire.VarintType), protowire.EncodeBool(value)), nil
	case string:
		return appendText(nil, 1, value), nil
	case json.Number:
		if integer, parseErr := value.Int64(); parseErr == nil {
			return protowire.AppendVarint(protowire.AppendTag(nil, 3, protowire.VarintType), uint64(integer)), nil
		}
		if !strings.ContainsAny(value.String(), ".eE") {
			return appendText(nil, 1, value.String()), nil // Beyond int64.
		}
		float, parseErr := value.Float64()
		if parseErr != nil {
			return nil, parseErr
		}
		return protowire.AppendFixed64(protowire.AppendTag(nil, 4, protowire.Fixed64Type), math.Float64bits(float)), nil
	case json.Delim:
		if value == '{' {
			list, objectErr := appendObject(nil, 1, decoder)
			return appendMessage(nil, 6, list), objectErr
		}
		var list []byte
		for decoder.More() {
			item, itemErr := anyValue(decoder)
			if itemErr != nil {
				return nil, itemErr
			}
			list = appendMessage(list, 1, item)
		}
		_, err = decoder.Token()
		return appendMessage(nil, 5, list), err
	default:
		return nil, nil // null is an AnyValue without a value.
	}
}

func appendKeyValue(message []byte, key string, value []byte) []byte {
	return appendMessage(appendText(message, 1, key), 2, value)
}

func appendMessage(message []byte, field protowire.Number, value []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(message, field, protowire.BytesType), value)
}

func appendText(message []byte, field protowire.Number, value string) []byte {
	value = strings.ToValidUTF8(value, "\uFFFD")
	return protowire.AppendString(protowire.AppendTag(message, field, protowire.BytesType), value)
}

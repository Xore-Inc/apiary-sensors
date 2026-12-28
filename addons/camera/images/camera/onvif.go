// The ONVIF side: the device and media services a client asks before it opens
// the stream. Everything that would change the camera is refused.
package main

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const maxBody = 64 << 10

type call struct {
	operation, username, password, passwordType, profile string
}

// parseSOAP reads the operation asked for (the first element inside Body) and
// what the client offered to sign in with.
func parseSOAP(body []byte) (call, error) {
	d := xml.NewDecoder(bytes.NewReader(body))
	var c call
	var path []string
	for depth := 0; ; {
		t, err := d.Token()
		if err == io.EOF {
			return c, nil
		}
		if err != nil {
			return c, err
		}
		switch t := t.(type) {
		case xml.StartElement:
			if depth++; depth > 16 {
				return c, fmt.Errorf("nested too deeply")
			}
			if len(path) > 0 && path[len(path)-1] == "Body" && c.operation == "" {
				c.operation = t.Name.Local
			}
			if t.Name.Local == "Password" {
				for _, a := range t.Attr {
					if a.Name.Local == "Type" {
						_, c.passwordType, _ = strings.Cut(a.Value, "#")
					}
				}
			}
			path = append(path, t.Name.Local)
		case xml.EndElement:
			depth--
			path = path[:max(0, len(path)-1)]
		case xml.CharData:
			if len(path) == 0 {
				continue
			}
			switch path[len(path)-1] {
			case "Username":
				c.username = string(t)
			case "Password":
				c.password = string(t)
			case "ProfileToken":
				c.profile = string(t)
			}
		}
	}
}

var hostPattern = regexp.MustCompile(`^[A-Za-z0-9.-]{1,100}$`)

// host is the name the client used to reach this camera, so that the addresses
// it is handed lead back here.
func (s *server) host(r *http.Request) string {
	h := r.Host
	if name, _, err := net.SplitHostPort(h); err == nil {
		h = name
	}
	if hostPattern.MatchString(h) {
		return h
	}
	return s.fallback
}

func soap(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
	out := `<?xml version="1.0" encoding="UTF-8"?>` +
		`<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope"` +
		` xmlns:tt="http://www.onvif.org/ver10/schema" xmlns:tds="http://www.onvif.org/ver10/device/wsdl"` +
		` xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:ter="http://www.onvif.org/ver10/error">` +
		`<SOAP-ENV:Body>` + body + `</SOAP-ENV:Body></SOAP-ENV:Envelope>`
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(status)
	io.WriteString(w, out)
}

func fault(w http.ResponseWriter, status int, code, subcode, reason string) {
	soap(w, status, `<SOAP-ENV:Fault><SOAP-ENV:Code><SOAP-ENV:Value>SOAP-ENV:`+code+`</SOAP-ENV:Value>`+
		`<SOAP-ENV:Subcode><SOAP-ENV:Value>ter:`+subcode+`</SOAP-ENV:Value></SOAP-ENV:Subcode></SOAP-ENV:Code>`+
		`<SOAP-ENV:Reason><SOAP-ENV:Text xml:lang="en">`+reason+`</SOAP-ENV:Text></SOAP-ENV:Reason></SOAP-ENV:Fault>`)
}

// changes is what would alter a camera, by the start of the operation's name.
var changes = regexp.MustCompile(`^(Set|Create|Delete|Add|Remove|Modify|Upgrade|Start|Stop|Restore|SystemReboot|Load)`)

const profile = `<tt:Name>mainStream</tt:Name>` +
	`<tt:VideoSourceConfiguration token="VSC_1"><tt:Name>VideoSource</tt:Name><tt:UseCount>1</tt:UseCount>` +
	`<tt:SourceToken>VideoSource_1</tt:SourceToken><tt:Bounds x="0" y="0" width="640" height="352"/></tt:VideoSourceConfiguration>` +
	`<tt:VideoEncoderConfiguration token="VEC_1"><tt:Name>VideoEncoder</tt:Name><tt:UseCount>1</tt:UseCount>` +
	`<tt:Encoding>JPEG</tt:Encoding><tt:Resolution><tt:Width>640</tt:Width><tt:Height>352</tt:Height></tt:Resolution>` +
	`<tt:Quality>55</tt:Quality><tt:RateControl><tt:FrameRateLimit>5</tt:FrameRateLimit><tt:EncodingInterval>1</tt:EncodingInterval>` +
	`<tt:BitrateLimit>1024</tt:BitrateLimit></tt:RateControl><tt:SessionTimeout>PT60S</tt:SessionTimeout></tt:VideoEncoderConfiguration>`

func (s *server) answer(c call, host, session string) (string, bool) {
	web := fmt.Sprintf("http://%s:%d/onvif/", host, s.httpPort)
	switch c.operation {
	case "GetSystemDateAndTime":
		now := time.Now().UTC()
		return fmt.Sprintf(`<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime><tt:DateTimeType>NTP</tt:DateTimeType>`+
			`<tt:DaylightSavings>false</tt:DaylightSavings><tt:TimeZone><tt:TZ>CET-1CEST,M3.5.0,M10.5.0/3</tt:TZ></tt:TimeZone>`+
			`<tt:UTCDateTime><tt:Time><tt:Hour>%d</tt:Hour><tt:Minute>%d</tt:Minute><tt:Second>%d</tt:Second></tt:Time>`+
			`<tt:Date><tt:Year>%d</tt:Year><tt:Month>%d</tt:Month><tt:Day>%d</tt:Day></tt:Date></tt:UTCDateTime>`+
			`</tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>`,
			now.Hour(), now.Minute(), now.Second(), now.Year(), now.Month(), now.Day()), true
	case "GetDeviceInformation":
		return `<tds:GetDeviceInformationResponse><tds:Manufacturer>Vistrel</tds:Manufacturer><tds:Model>VD-210</tds:Model>` +
			`<tds:FirmwareVersion>2.4.11</tds:FirmwareVersion><tds:SerialNumber>VD210-21470386</tds:SerialNumber>` +
			`<tds:HardwareId>1.1</tds:HardwareId></tds:GetDeviceInformationResponse>`, true
	case "GetCapabilities":
		return `<tds:GetCapabilitiesResponse><tds:Capabilities><tt:Device><tt:XAddr>` + web + `device_service</tt:XAddr></tt:Device>` +
			`<tt:Media><tt:XAddr>` + web + `media_service</tt:XAddr><tt:StreamingCapabilities><tt:RTPMulticast>false</tt:RTPMulticast>` +
			`<tt:RTP_TCP>true</tt:RTP_TCP><tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP></tt:StreamingCapabilities></tt:Media>` +
			`</tds:Capabilities></tds:GetCapabilitiesResponse>`, true
	case "GetServices":
		service := func(namespace, name string) string {
			return `<tds:Service><tds:Namespace>` + namespace + `</tds:Namespace><tds:XAddr>` + web + name +
				`</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version></tds:Service>`
		}
		return `<tds:GetServicesResponse>` + service("http://www.onvif.org/ver10/device/wsdl", "device_service") +
			service("http://www.onvif.org/ver10/media/wsdl", "media_service") + `</tds:GetServicesResponse>`, true
	case "GetScopes":
		out := `<tds:GetScopesResponse>`
		for _, scope := range []string{"type/video_encoder", "Profile/Streaming", "name/CAM%2002", "location/dock"} {
			out += `<tds:Scopes><tt:ScopeDef>Fixed</tt:ScopeDef><tt:ScopeItem>onvif://www.onvif.org/` + scope + `</tt:ScopeItem></tds:Scopes>`
		}
		return out + `</tds:GetScopesResponse>`, true
	case "GetProfiles":
		return `<trt:GetProfilesResponse><trt:Profiles token="Profile_1" fixed="true">` + profile + `</trt:Profiles></trt:GetProfilesResponse>`, true
	case "GetProfile":
		return `<trt:GetProfileResponse><trt:Profile token="Profile_1" fixed="true">` + profile + `</trt:Profile></trt:GetProfileResponse>`, true
	case "GetStreamUri":
		return fmt.Sprintf(`<trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>rtsp://%s:%d/stream1?sid=%s</tt:Uri>`+
			`<tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>`+
			`<tt:Timeout>PT60S</tt:Timeout></trt:MediaUri></trt:GetStreamUriResponse>`, host, s.rtspPort, s.issue(session)), true
	case "GetSnapshotUri":
		return `<trt:GetSnapshotUriResponse><trt:MediaUri><tt:Uri>` + web + `snapshot</tt:Uri>` +
			`<tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>` +
			`<tt:Timeout>PT60S</tt:Timeout></trt:MediaUri></trt:GetSnapshotUriResponse>`, true
	}
	return "", false
}

var events = map[string]string{"GetStreamUri": "stream_uri", "GetSnapshotUri": "snapshot_uri"}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, portText, _ := net.SplitHostPort(r.RemoteAddr)
	port, _ := strconv.Atoi(portText)
	e := event{SrcIP: host, SrcPort: port, Port: s.httpPort, Session: s.connectionSession(r), Method: clean(r.Method),
		Host: clean(r.Host)}
	credentials(&e, r.Header.Get("Authorization"))
	address(&e, r.RequestURI)
	e.UserAgent = headerText(&e, r.UserAgent())
	emit := func(name string, status int) {
		e.Event, e.Status = name, status
		s.log.emit(e)
	}
	if r.Method == http.MethodGet && r.URL.Path == "/onvif/snapshot" {
		f, err := s.camera.frame(time.Now())
		if err != nil || !s.snaps.allow(sourceKey(host), time.Now()) || !s.spend(host, len(f.jpeg)) {
			emit("snapshot", 503)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		e.Bytes = int64(len(f.jpeg))
		emit("snapshot", 200)
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("Content-Length", strconv.Itoa(len(f.jpeg)))
		w.Write(f.jpeg)
		return
	}
	if r.Method != http.MethodPost || (r.URL.Path != "/onvif/device_service" && r.URL.Path != "/onvif/media_service") {
		emit("http_request", 404)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	var c call
	if err == nil {
		c, err = parseSOAP(body)
	}
	e.Operation, e.Profile = clean(c.operation), clean(c.profile)
	if c.username != "" {
		e.Username, e.Password, e.AuthScheme = clean(c.username), clean(c.password), clean("ws-"+c.passwordType)
	}
	if err != nil || c.operation == "" {
		emit("onvif_malformed", 400)
		fault(w, 400, "Sender", "WellFormed", "XML not well formed")
		return
	}
	if changes.MatchString(c.operation) {
		emit("write_attempt", 400)
		fault(w, 400, "Sender", "NotAuthorized", "Sender not authorized")
		return
	}
	out, ok := s.answer(c, s.host(r), e.Session)
	if !ok {
		emit("onvif_unsupported", 500)
		fault(w, 500, "Receiver", "ActionNotSupported", "Optional action not implemented")
		return
	}
	name, ok := events[c.operation]
	if !ok {
		name = "onvif_request"
	}
	emit(name, 200)
	soap(w, 200, out)
}

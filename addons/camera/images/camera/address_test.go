package main

import (
	"encoding/base64"
	"net/http"
	"testing"
)

func TestASignInInTheAddress(t *testing.T) {
	for _, c := range []struct{ target, path, user, password string }{
		{"rtsp://cam/stream1", "rtsp://cam/stream1", "", ""},
		{"*", "*", "", ""},
		{"rtsp://admin:pw1@cam:554/stream1?sid=1", "rtsp://cam:554/stream1?sid=1", "admin", "pw1"},
		{"rtsp://admin@cam/stream1", "rtsp://cam/stream1", "admin", ""},
		{"rtsp://:pw1@cam/stream1", "rtsp://cam/stream1", "", "pw1"},
		{"rtsp://admin:p%40s%3as@cam/", "rtsp://cam/", "admin", "p@s:s"},
		{"rtsp://admin:p%zz@cam/", "rtsp://cam/", "admin", "p%zz"},
		{"rtsp://admin:p@s:s@cam/", "rtsp://cam/", "admin", "p@s:s"},
		{"rtsp://admin:p/s?s#s@cam/stream1", "rtsp://cam/stream1", "admin", "p/s?s#s"},
		{"rtsp://admin:pw1@[2001:db8::1]:554/a", "rtsp://[2001:db8::1]:554/a", "admin", "pw1"},
		{"rtsp://[2001:db8::1]:554/a@b", "rtsp://[2001:db8::1]:554/a@b", "", ""},
		{"rtsp://cam:554/a@b", "rtsp://cam:554/a@b", "", ""},
		{"rtsp://cam/a@b", "rtsp://cam/a@b", "", ""},
		{"rtsp://", "rtsp://", "", ""},
		{"/live?user=admin&password=p_w&channel=1", "/live?user=&password=&channel=1", "admin", "p_w"},
		{"/user=admin_password=pw1_channel=1_stream=0.sdp", "/user=_password=_channel=1_stream=0.sdp", "admin", "pw1"},
		{"/a?USR=admin&pwd=p%26w", "/a?USR=&pwd=", "admin", "p&w"},
		{"rtsp://a:b@cam/?user=c&pass=d", "rtsp://cam/?user=&pass=", "a", "b"},
		{"/user/pass", "/user/pass", "", ""},
		{"/live?loginuse=admin&loginpas=x1", "/live?loginuse=&loginpas=", "admin", "x1"},
		{"/live?pw=a&psw=b&pswd=c&secret=d&userpassword=e", "/live?pw=&psw=&pswd=&secret=&userpassword=", "", "a"},
		{"/live?u=1&pass%77ord=x1", "/live?u=1&pass%77ord=", "", "x1"},
		{"/live?auth=YWRtaW46eDE=&c=1", "/live?auth=&c=1", "admin", "x1"},
		{"/live?auth=YWRtaW46eDE%3D", "/live?auth=", "admin", "x1"},
		{"/live?auth=none", "/live?auth=none", "", ""},
		{"/live?user=a&password=a/b?c_d=e#f&c=1", "/live?user=&password=&c=1", "a", "a/b?c_d=e#f"},
		{"/live?user=a_password=b", "/live?user=_password=", "a", "b"},
		{"/live?password=x1/trackID=1", "/live?password=/trackID=1", "", "x1"},
		{"/live#password=x1", "/live#password=", "", "x1"},
		{"rtsp://admin:123/x1@cam/", "rtsp://cam/", "admin", "123/x1"},
		{"rtsp://admin:123?x1@cam:554/a", "rtsp://cam:554/a", "admin", "123?x1"},
		{"rtsp://10.0.0.5:9000/a@b", "rtsp://10.0.0.5:9000/a@b", "", ""},
		{"//admin:x1@cam/a", "//cam/a", "admin", "x1"},
		{"admin:x1@cam/a", "cam/a", "admin", "x1"},
		{"rtsp:/admin:x1@cam/a", "rtsp:/cam/a", "admin", "x1"},
		{"/a:b@c/d", "/a:b@c/d", "", ""},
		{"/x?u=ftp://a:b@c/", "/x?u=ftp://a:b@c/", "", ""},
		{"/x?u=rtsp://h:abc/y@z", "/x?u=rtsp://h:abc/y@z", "", ""},
		{"/live?password=a;REST", "/live?password=", "", "a;REST"},
		{"/live?password=a;user=b", "/live?password=;user=", "b", "a"},
		{"/live?user%3dadmin&password%3Dx1", "/live?user%3d&password%3D", "admin", "x1"},
		{"/live?token=x1", "/live?token=", "", "x1"},
		{"/live?passphrase=x1", "/live?passphrase=", "", "x1"},
		{"/live?p=1&key=2", "/live?p=1&key=2", "", ""},
		{"/live?user=a&p=x1", "/live?user=&p=", "a", "x1"},
		{"/live?u=a&key=x1", "/live?u=a&key=", "", "x1"},
		{"/live?password[]=x1", "/live?password[]=", "", "x1"},
		{"/live?user[username]=a&user%5Bpassword%5D=x1", "/live?user[username]=&user%5Bpassword%5D=", "a", "x1"},
		{"rtsp://admin:554/x1@cam.example/a", "rtsp://cam.example/a", "admin", "554/x1"},
		{"rtsp://admin:554/x1@cam:554/a", "rtsp://cam:554/a", "admin", "554/x1"},
		{"rtsp://cam/x?u=ftp://a:b@c/", "rtsp://cam/x?u=ftp://a:b@c/", "", ""},
	} {
		if path, user, password := signIn(c.target); path != c.path || user != c.user || password != c.password {
			t.Errorf("%q: %q %q %q", c.target, path, user, password)
		}
	}
}

func TestEveryRequestLogsItsAddressWithoutTheSignIn(t *testing.T) {
	ct := start(t, defaultLimits(), false)
	c := dial(t, ct.rtsp, "")
	url := "rtsp://admin:pw1@camera/stream1"
	for _, method := range []string{"OPTIONS", "DESCRIBE"} {
		if code, head := c.do(method, url); code != 200 {
			t.Fatal(head)
		}
	}
	session := c.setup(url)
	for _, method := range []string{"PLAY", "GET_PARAMETER", "PAUSE", "RECORD", "TEARDOWN"} {
		c.do(method, url, session)
	}
	res, err := http.Get("http://" + ct.web + "/onvif/snapshot?user=admin&password=pw1")
	if err != nil || res.StatusCode != 200 {
		t.Fatal(err)
	}
	res.Body.Close()
	ct.log.wait(t, "teardown")
	ct.log.wait(t, "snapshot")
	events := ct.log.events()
	if len(events) < 9 {
		t.Fatalf("%+v", events)
	}
	for _, e := range events {
		if e.Username != "admin" || e.Password != "pw1" || e.AuthScheme != "url" ||
			(e.Path != "rtsp://camera/stream1" && e.Path != "rtsp://camera/stream1/trackID=1" && e.Path != "/onvif/snapshot?user=&password=") {
			t.Errorf("%+v", e)
		}
	}
}

func TestAnAddressInAHeaderText(t *testing.T) {
	for _, c := range []struct{ text, want, user, password string }{
		{"curl http://admin:p%40s" + "@camera/x", "curl http://camera/x", "admin", "p@s"},
		{"a (+https://example.com/bot) b@c", "a (+https://example.com/bot) b@c", "", ""},
	} {
		e := event{}
		if got := headerText(&e, c.text); got != c.want || e.Username != c.user || e.Password != c.password {
			t.Errorf("%q: %q %+v", c.text, got, e)
		}
	}
}

func TestTheHeaderComesBeforeTheAddress(t *testing.T) {
	ct := start(t, defaultLimits(), false)
	dial(t, ct.rtsp, "").do("DESCRIBE", "rtsp://a:b@camera/stream1",
		"Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte("c:d")))
	e := ct.log.wait(t, "describe")
	if e.Username != "c" || e.Password != "d" || e.AuthScheme != "basic" || e.Path != "rtsp://camera/stream1" {
		t.Fatalf("%+v", e)
	}
}

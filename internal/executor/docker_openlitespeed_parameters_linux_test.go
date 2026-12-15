package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"strings"
	"testing"
	"time"
)

func TestOpenLiteSpeedMainParameter(t *testing.T) {
	raw := "errorlog logs/error.log {\n rollingSize 10M\n}\naccesslog logs/access.log {\n rollingSize 20M\n}\ntuning{\n connTimeout 300 # seconds\n}\nvirtualhost demo {\n connTimeout 10\n}\n"
	for _, tc := range []struct{ key, from, to string }{{"connTimeout", "300", "301"}, {"rollingSize", "10M", "11M"}} {
		p := core.OpenLiteSpeedParameter{Name: tc.key, Value: tc.to}
		out, prev, err := renderOpenLiteSpeedParameter(raw, p)
		if err != nil || prev != tc.from || out != strings.Replace(raw, tc.from, tc.to, 1) {
			t.Fatal(out, prev, err)
		}
		for _, bad := range []string{raw + raw, raw + "include file\n", raw + "site {\n", ""} {
			if _, _, err := renderOpenLiteSpeedParameter(bad, p); err == nil {
				t.Fatal("ambiguous config accepted")
			}
		}
	}
	const id = "49809910be230ff35c5784b32be45ae9"
	dir := "/var/lib/docker/volumes/panel_49809910be23_server-conf/_data"
	if _, err := openLiteSpeedScopedArgs(id, id, dir, true); err != nil {
		t.Fatal(err)
	}
	if _, err := openLiteSpeedScopedArgs(id, id, dir, false); err == nil {
		t.Fatal("site writes admitted at root")
	}
	if _, err := openLiteSpeedScopedArgs(id, id, dir+"/vhosts/demo", true); err == nil {
		t.Fatal("main writes escaped scope")
	}
}

func TestOpenLiteSpeedGenerationHandoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	values := []string{"4:1", "4:1", "5:1", "", "5:1", "5:2", "5:2"}
	got, e := stableOpenLiteSpeedGeneration(ctx, "4:1", time.Millisecond, func(context.Context) (string, error) {
		if len(values) == 0 {
			t.Fatal("excess read")
		}
		s := values[0]
		values = values[1:]
		if s == "" {
			return "", errors.New("stale PID")
		}
		return s, nil
	})
	if e != nil || got != "5:2" || len(values) != 0 {
		t.Fatal(got, e)
	}
	cancel()
	if _, e = stableOpenLiteSpeedGeneration(ctx, "", time.Millisecond, func(context.Context) (string, error) { t.Fatal("read after cancellation"); return "", nil }); e == nil {
		t.Fatal("cancellation ignored")
	}
}

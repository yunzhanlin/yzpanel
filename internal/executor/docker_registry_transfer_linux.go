package executor

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"local/panel/internal/core"
)

func dockerRegistryTransfer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var in core.RegistryTransfer
	if !readJSON(w, r, &in) {
		return
	}
	if r.URL.RawQuery != "" || !in.Valid() {
		respond(w, 400, map[string]string{"error": "仓库操作参数无效"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	client := dockerClient(2 * time.Minute)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	auth, _ := json.Marshal(map[string]string{"username": in.Username, "password": in.Password, "serveraddress": in.Host})
	defer clear(auth)
	header := base64.URLEncoding.EncodeToString(auth)
	ref := in.Host + "/" + in.Repository + ":" + in.Tag
	read := func(ctx context.Context, image string) ([]byte, error) {
		return dockerRequest(ctx, "GET", "/images/"+url.PathEscape(image)+"/json", nil, nil, 1<<20)
	}
	var err error
	if in.Action == "pull" {
		err = dockerPullAuthenticated(ctx, ref, client, read, header)
	} else {
		raw, e := read(ctx, ref)
		var image struct {
			ID   string   `json:"Id"`
			Tags []string `json:"RepoTags"`
		}
		match := false
		if e == nil && json.Unmarshal(raw, &image) == nil && image.ID == in.ImageID {
			for _, tag := range image.Tags {
				if dockerFamiliarPullReference(tag) == dockerFamiliarPullReference(ref) {
					match = true
				}
			}
		}
		if !match {
			respond(w, 409, map[string]string{"error": "本地镜像标签与确认的 ID 不一致"})
			return
		}
		err = pushRegistryTag(ctx, client, in, header)
	}
	if err != nil {
		respond(w, 409, map[string]string{"error": "镜像传输未取得完整回执，请核对仓库和本地镜像"})
		return
	}
	respond(w, 200, map[string]string{"image": ref, "action": in.Action})
}

func pushRegistryTag(ctx context.Context, c *http.Client, in core.RegistryTransfer, auth string) error {
	bad := errors.New("镜像推送未确认")
	req, e := http.NewRequestWithContext(ctx, "POST", "http://docker/images/"+url.PathEscape(in.Host+"/"+in.Repository)+"/push?tag="+url.QueryEscape(in.Tag), nil)
	if e != nil {
		return bad
	}
	req.Header.Set("X-Registry-Auth", auth)
	res, e := c.Do(req)
	if e != nil {
		return bad
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return bad
	}
	limited := &io.LimitedReader{R: res.Body, N: dockerPullStreamLimit + 1}
	scan := bufio.NewScanner(limited)
	scan.Buffer(make([]byte, 65536), dockerPullEventLimit)
	digest := ""
	for scan.Scan() {
		fields, err := dockerPullJSONObject(scan.Bytes())
		if err != nil {
			return bad
		}
		for k := range fields {
			if strings.EqualFold(k, "error") || strings.EqualFold(k, "errorDetail") {
				return bad
			}
		}
		if aux, ok := fields["aux"]; ok {
			var reply struct {
				Tag    string
				Digest string
				Size   int64
			}
			if json.Unmarshal(aux, &reply) != nil || reply.Tag != in.Tag || !dockerPullDigestPattern.MatchString(reply.Digest) || reply.Size <= 0 || digest != "" {
				return bad
			}
			digest = reply.Digest
		} else if status, ok := dockerPullJSONString(fields["status"]); !ok || status == "" {
			return bad
		}
	}
	if scan.Err() != nil || limited.N == 0 || ctx.Err() != nil || digest == "" {
		return bad
	}
	return nil
}

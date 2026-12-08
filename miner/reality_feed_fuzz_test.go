package miner

import "testing"

func FuzzParseAtomFeed(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><id>1</id><published>2026-12-08T05:10:00Z</published><title>T</title><summary>S</summary></entry></feed>`))
	f.Add([]byte(`<!DOCTYPE lolz [<!ENTITY lol "lol">]><feed><entry><id>&lol;</id></entry></feed>`))
	f.Add([]byte(`<feed><entry><updated>invalid-date</updated><content></content></entry></feed>`))
	f.Add([]byte{})
	f.Add([]byte{0xff, 0xfe, 0x00, 0x3c})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256*1024 {
			return
		}
		_, _ = ParseAtomFeed("arxiv", data)
	})
}

func FuzzParseGitHubCommitsJSON(f *testing.F) {
	f.Add([]byte(`[{"sha":"abc123","commit":{"message":"init","committer":{"date":"2026-12-08T05:15:00Z"}}}]`))
	f.Add([]byte(`[{"sha":"","commit":{"message":null,"author":{"date":"not-a-date"}}}]`))
	f.Add([]byte(`[[[[[[[[[[[]]]]]]]]]]]`))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256*1024 {
			return
		}
		_, _ = ParseGitHubCommitsJSON("github", data)
	})
}

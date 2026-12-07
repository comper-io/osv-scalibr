// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gitfs

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
)

func TestDirEntryInfoReportsBlobSize(t *testing.T) {
	dir := t.TempDir()
	repo, err := git.PlainInit(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("0123456789")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.txt", "sub/b.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wt, err := repo.Worktree()
	if err != nil {
		t.Fatal(err)
	}
	if err := wt.AddGlob("."); err != nil {
		t.Fatal(err)
	}
	if _, err := wt.Commit("init", &git.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com"}}); err != nil {
		t.Fatal(err)
	}

	g, err := New(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := g.Open("sub")
	if err != nil {
		t.Fatal(err)
	}
	fromOpen, err := sub.(fs.ReadDirFile).ReadDir(-1)
	if err != nil {
		t.Fatal(err)
	}
	fromReadDir, err := g.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range append(fromOpen, fromReadDir...) {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		want := int64(len(content))
		if e.IsDir() {
			want = 0
		}
		if info.Size() != want {
			t.Errorf("%s: Info().Size() = %d, want %d", e.Name(), info.Size(), want)
		}
	}
}

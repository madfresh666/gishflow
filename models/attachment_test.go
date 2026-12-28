package models

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io/ioutil"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/check.v1"
)

// zipOfficeExts are the Office Open XML container formats that
// ApplyTemplate re-zips. Byte-exact comparison of a re-zipped
// container is brittle across Go toolchain versions because
// archive/zip writes its own DEFLATE output and extended-timestamp
// extras — the compressed bytes differ even when the inner XML is
// identical. For those formats we compare the inner-file contents
// instead; for plain-text formats (.txt/.ics/.html) byte-exact
// comparison stays.
var zipOfficeExts = map[string]bool{
	".docx": true, ".docm": true,
	".pptx": true, ".pptm": true,
	".xlsx": true, ".xlsm": true,
}

func (s *ModelsSuite) TestAttachment(c *check.C) {
	ptx := PhishingTemplateContext{
		BaseRecipient: BaseRecipient{
			FirstName: "Foo",
			LastName:  "Bar",
			Email:     "foo@bar.com",
			Position:  "Space Janitor",
		},
		BaseURL:     "http://testurl.com",
		URL:         "http://testurl.com/?rid=1234567",
		TrackingURL: "http://testurl.local/track?rid=1234567",
		Tracker:     "<img alt='' style='display: none' src='http://testurl.local/track?rid=1234567'/>",
		From:        "From Address",
		RId:         "1234567",
	}

	files, err := ioutil.ReadDir("testdata")
	if err != nil {
		log.Fatalf("Failed to open attachment folder 'testdata': %v\n", err)
	}
	for _, ff := range files {
		if !ff.IsDir() && !strings.Contains(ff.Name(), "templated") {
			fname := ff.Name()
			fmt.Printf("Checking attachment file -> %s\n", fname)
			data := readFile("testdata/" + fname)
			if filepath.Ext(fname) == ".b64" {
				fname = fname[:len(fname)-4]
			}
			a := Attachment{
				Content: data,
				Name:    fname,
			}
			t, err := a.ApplyTemplate(ptx)
			c.Assert(err, check.Equals, nil)
			c.Assert(a.vanillaFile, check.Equals, strings.Contains(fname, "without-vars"))
			c.Assert(a.vanillaFile, check.Not(check.Equals), strings.Contains(fname, "with-vars"))

			// Verfify template was applied as expected
			tt, err := ioutil.ReadAll(t)
			if err != nil {
				log.Fatalf("Failed to parse templated file '%s': %v\n", fname, err)
			}
			expectedPath := "testdata/" + strings.TrimSuffix(ff.Name(), filepath.Ext(ff.Name())) + ".templated" + filepath.Ext(ff.Name())
			expectedOutput := readFile(expectedPath)

			innerExt := filepath.Ext(fname)
			if zipOfficeExts[strings.ToLower(innerExt)] {
				// Office zip containers: compare the decompressed
				// inner files, which is what ApplyTemplate actually
				// transforms. The outer zip bytes depend on the
				// archive/zip version and are not a correctness
				// property of the templater.
				expectedBytes, decErr := base64.StdEncoding.DecodeString(expectedOutput)
				c.Assert(decErr, check.Equals, nil)
				got := zipEntries(c, tt)
				want := zipEntries(c, expectedBytes)
				c.Assert(got, check.DeepEquals, want)
			} else {
				templatedFile := base64.StdEncoding.EncodeToString(tt)
				c.Assert(templatedFile, check.Equals, expectedOutput)
			}
		}
	}
}

// zipEntries returns a sorted name->content map for every file in a
// zip archive. Used to compare two office-document outputs by their
// payload rather than by their outer zip bytes.
func zipEntries(c *check.C, raw []byte) map[string]string {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	c.Assert(err, check.Equals, nil)
	out := make(map[string]string, len(zr.File))
	names := make([]string, 0, len(zr.File))
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	sort.Strings(names)
	byName := make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		byName[f.Name] = f
	}
	for _, name := range names {
		rc, err := byName[name].Open()
		c.Assert(err, check.Equals, nil)
		b, err := ioutil.ReadAll(rc)
		rc.Close()
		c.Assert(err, check.Equals, nil)
		out[name] = string(b)
	}
	return out
}

func readFile(fname string) string {
	f, err := os.Open(fname)
	if err != nil {
		log.Fatalf("Failed to open file '%s': %v\n", fname, err)
	}
	reader := bufio.NewReader(f)
	content, err := ioutil.ReadAll(reader)
	if err != nil {
		log.Fatalf("Failed to read file '%s': %v\n", fname, err)
	}
	data := ""
	if filepath.Ext(fname) == ".b64" {
		data = string(content)
	} else {
		data = base64.StdEncoding.EncodeToString(content)
	}
	return data
}

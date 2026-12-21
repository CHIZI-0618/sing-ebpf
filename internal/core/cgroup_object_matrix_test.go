//go:build with_ebpf && (linux || android)

package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCgroupObjectVariantMatrixIsCompleteAndUnique(t *testing.T) {
	if got, want := len(cgroupObjectVariants), 1<<4; got != want {
		t.Fatalf("cgroup object variants = %d, want all %d feature combinations", got, want)
	}
	seenNames := make(map[string]struct{}, len(cgroupObjectVariants))
	seenCombinations := make(map[[4]bool]struct{}, len(cgroupObjectVariants))
	repositoryRoot := cgroupObjectTestRepositoryRoot(t)
	generationSource, err := os.ReadFile(filepath.Join(repositoryRoot, "generate.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range cgroupObjectVariants {
		if variant.name == "" || variant.load == nil {
			t.Fatalf("incomplete cgroup object variant: %+v", variant)
		}
		if _, loaded := seenNames[variant.name]; loaded {
			t.Fatalf("duplicate cgroup object name %q", variant.name)
		}
		seenNames[variant.name] = struct{}{}
		if _, err = os.Stat(filepath.Join(repositoryRoot, "native", variant.name+".bpf.c")); err != nil {
			t.Errorf("source for object %q is missing: %v", variant.name, err)
		}
		if !strings.Contains(string(generationSource), "-output-stem "+variant.name+" ") {
			t.Errorf("generate.go has no bpf2go entry for object %q", variant.name)
		}
		combination := [4]bool{variant.directTGID, variant.bypassMark, variant.skStorage, variant.coarseTime}
		if _, loaded := seenCombinations[combination]; loaded {
			t.Fatalf("duplicate cgroup object feature combination: %+v", combination)
		}
		seenCombinations[combination] = struct{}{}
	}

	for directTGID := range 2 {
		for bypassMark := range 2 {
			for skStorage := range 2 {
				for coarseTime := range 2 {
					flags := [4]bool{directTGID != 0, bypassMark != 0, skStorage != 0, coarseTime != 0}
					variant, loaded := findCgroupObjectVariant(flags[0], flags[1], flags[2], flags[3])
					if !loaded {
						t.Fatalf("missing cgroup object variant for %v", flags)
					}
					if _, loaded = seenCombinations[flags]; !loaded {
						t.Fatalf("selector returned an unregistered cgroup object variant for %v: %q", flags, variant.name)
					}
					selected, err := cgroupLoadSpec(&cgroupRuntime{
						direct_tgid: flags[0], bypass_marks: flags[1], sk_storage: flags[2], coarse_time_supported: flags[3],
					})
					if err != nil || selected == nil {
						t.Fatalf("select cgroup object for %v: %v", flags, err)
					}
				}
			}
		}
	}
}

func cgroupObjectTestRepositoryRoot(t *testing.T) string {
	t.Helper()

	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err = os.Stat(filepath.Join(directory, "generate.go")); err == nil {
			if _, err = os.Stat(filepath.Join(directory, "native")); err == nil {
				return directory
			}
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			t.Fatal("could not locate sing-ebpf repository root")
		}
		directory = parent
	}
}

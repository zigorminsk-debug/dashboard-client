package devmon

import "testing"

func TestStorageKind(t *testing.T) {
	const ty = "1.3.6.1.2.1.25.2.1."
	cases := []struct{ typ, descr, want string }{
		{ty + "2", "Physical memory", StorageRAM},
		{ty + "2", "main memory", StorageRAM},
		{ty + "3", "Virtual memory", ""},
		{ty + "3", "Swap space", ""},
		{ty + "1", "Memory buffers", ""},
		{ty + "1", "Cached memory", ""},
		{ty + "1", "Shared memory", ""},
		{ty + "4", "/volume1", StorageDisk},
		{"." + ty + "4", "C:\\ Label:  Serial Number 1", StorageDisk},
		{ty + "9", "flash", StorageDisk},
		{ty + "10", "/mnt/nfs", StorageDisk},
		{ty + "7", "/media/cdrom", ""},
		// no type (older agent): the description decides
		{"", "Cached memory", ""},
		{"", "Virtual memory", ""},
		{"", "Physical memory", StorageRAM},
		{"", "/program", StorageDisk}, // «ram» inside a word is not RAM
		{"", "/", StorageDisk},
		{"", "", ""},
	}
	for _, c := range cases {
		if got := StorageKind(c.typ, c.descr); got != c.want {
			t.Errorf("StorageKind(%q, %q) = %q, want %q", c.typ, c.descr, got, c.want)
		}
	}
}

func TestStorageAlertKeyStable(t *testing.T) {
	if StorageAlertKey("/volume1") != StorageAlertKey(" /Volume1 ") {
		t.Fatal("the key must not depend on case and spaces")
	}
	if StorageAlertKey("/volume1") == StorageAlertKey("/volume2") {
		t.Fatal("different partitions need different keys")
	}
	if StorageAlertKey("") == "" || len(StorageAlertKey(string(make([]byte, 500))+"x")) > 80 {
		t.Fatal("empty or long descriptions")
	}
}

func TestSortIndexesNumeric(t *testing.T) {
	k := []string{"10", "2", "1"}
	SortIndexes(k)
	if k[0] != "1" || k[1] != "2" || k[2] != "10" {
		t.Fatalf("got %v", k)
	}
}

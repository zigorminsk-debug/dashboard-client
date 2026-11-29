package admin

// DiffLine is one line of a configuration diff: K is ' ' (unchanged), '+'
// (added in the newer version) or '-' (removed).
type DiffLine struct {
	K string `json:"k"`
	T string `json:"t"`
	A int    `json:"a,omitempty"` // line number in the old version
	B int    `json:"b,omitempty"` // line number in the new version
}

// DiffHunk is a group of changes with a few lines of context around them.
type DiffHunk struct {
	Lines []DiffLine `json:"lines"`
}

// diffLines computes a line diff of two texts (longest common subsequence
// after trimming the common prefix and suffix; very large changed regions
// fall back to "everything replaced").
func diffLines(a, b []string) []DiffLine {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	out := make([]DiffLine, 0, len(a)+len(b))
	for i := 0; i < pre; i++ {
		out = append(out, DiffLine{K: " ", T: a[i], A: i + 1, B: i + 1})
	}
	am, bm := a[pre:len(a)-suf], b[pre:len(b)-suf]
	n, m := len(am), len(bm)
	if n > 0 && m > 0 && n*m <= 9_000_000 {
		// lcs[i][j] = LCS length of am[i:], bm[j:]
		w := m + 1
		lcs := make([]int32, (n+1)*w)
		for i := n - 1; i >= 0; i-- {
			for j := m - 1; j >= 0; j-- {
				if am[i] == bm[j] {
					lcs[i*w+j] = lcs[(i+1)*w+j+1] + 1
				} else if lcs[(i+1)*w+j] >= lcs[i*w+j+1] {
					lcs[i*w+j] = lcs[(i+1)*w+j]
				} else {
					lcs[i*w+j] = lcs[i*w+j+1]
				}
			}
		}
		i, j := 0, 0
		for i < n || j < m {
			switch {
			case i < n && j < m && am[i] == bm[j]:
				out = append(out, DiffLine{K: " ", T: am[i], A: pre + i + 1, B: pre + j + 1})
				i++
				j++
			case j < m && (i == n || lcs[i*w+j+1] >= lcs[(i+1)*w+j]):
				out = append(out, DiffLine{K: "+", T: bm[j], B: pre + j + 1})
				j++
			default:
				out = append(out, DiffLine{K: "-", T: am[i], A: pre + i + 1})
				i++
			}
		}
	} else {
		for i, s := range am {
			out = append(out, DiffLine{K: "-", T: s, A: pre + i + 1})
		}
		for j, s := range bm {
			out = append(out, DiffLine{K: "+", T: s, B: pre + j + 1})
		}
	}
	for i := len(a) - suf; i < len(a); i++ {
		out = append(out, DiffLine{K: " ", T: a[i], A: i + 1, B: i - len(a) + len(b) + 1})
	}
	return out
}

// diffStats counts added and removed lines.
func diffStats(d []DiffLine) (added, removed int) {
	for _, l := range d {
		switch l.K {
		case "+":
			added++
		case "-":
			removed++
		}
	}
	return
}

// diffHunks keeps only changed lines with ctx lines of context.
func diffHunks(d []DiffLine, ctx int) []DiffHunk {
	var hunks []DiffHunk
	keep := make([]bool, len(d))
	for i, l := range d {
		if l.K != " " {
			for j := i - ctx; j <= i+ctx; j++ {
				if j >= 0 && j < len(d) {
					keep[j] = true
				}
			}
		}
	}
	var cur *DiffHunk
	for i, l := range d {
		if !keep[i] {
			cur = nil
			continue
		}
		if cur == nil {
			hunks = append(hunks, DiffHunk{})
			cur = &hunks[len(hunks)-1]
		}
		cur.Lines = append(cur.Lines, l)
	}
	return hunks
}

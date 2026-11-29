package main

// A299 (29.11.2026): the child's-sex indicator table, computed on the server
// from the natal chart lines the app already sends (chat system prompt and
// call instructions), so the model reads a finished count instead of
// classifying signs itself. The 15:07–15:09 acceptance runs showed why: the
// chat (en) called Gemini "even, feminine", the call called it "neutral", and
// the two gave opposite leans on the same chart. Coordinator 15:10: the total
// is a deterministic «N of M», the model takes the conclusion from the table
// and does not recount the signs, and it offers to add the wife's / the
// child's mother's chart.
//
// Classical rules used (Parashari): odd signs (Aries, Gemini, Leo, Libra,
// Sagittarius, Aquarius) lean to a boy, even signs to a girl; Sun, Mars and
// Jupiter are male planets, Moon and Venus female, Mercury and Saturn neutral
// (not counted); graha drishti — every planet aspects the 7th from itself,
// Mars also the 4th and 8th, Jupiter the 5th and 9th, Saturn the 3rd and 10th.
// Navamsha (D9) and saptamsha (D7) are computed from the D1 longitudes.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var zodiacAbbr = []string{"Ari", "Tau", "Gem", "Can", "Leo", "Vir", "Lib", "Sco", "Sag", "Cap", "Aqu", "Pis"}
var zodiacName = []string{"Aries", "Taurus", "Gemini", "Cancer", "Leo", "Virgo", "Libra", "Scorpio", "Sagittarius",
	"Capricorn", "Aquarius", "Pisces"}

// sign lords, index by sign
var signLord = []string{"Mars", "Venus", "Mercury", "Moon", "Sun", "Mercury", "Venus", "Mars", "Jupiter", "Saturn",
	"Saturn", "Jupiter"}

var chartBodyNames = map[string]string{"Sun": "Sun", "Moon": "Moon", "Merc": "Mercury", "Venu": "Venus", "Mars": "Mars",
	"Jupi": "Jupiter", "Satu": "Saturn", "Asce": "Ascendant"}

// «Sun : 16Sco48   + 0:00' …», «Merc:  1Sco18 …», «Asce: 12Aqu02 …» (Astrolog text output)
var chartBodyLine = regexp.MustCompile(`(?m)^(Sun |Moon|Merc|Venu|Mars|Jupi|Satu|Asce)\s?:\s*(\d{1,2})(Ari|Tau|Gem|Can|Leo|Vir|Lib|Sco|Sag|Cap|Aqu|Pis)(\d{2})`)

// natalLongitudes reads the first D1 block («NATAL CHART (D1)» heading, with or
// without «===») and returns sidereal longitudes in degrees; ok only when the
// ascendant and all seven planets were found.
func natalLongitudes(text string) (map[string]float64, bool) {
	i := strings.Index(text, "NATAL CHART (D1)")
	if i < 0 {
		return nil, false
	}
	body := text[i+len("NATAL CHART (D1)"):]
	if j := strings.Index(body, "\n==="); j >= 0 {
		body = body[:j]
	}
	out := map[string]float64{}
	for _, m := range chartBodyLine.FindAllStringSubmatch(body, -1) {
		name := chartBodyNames[strings.TrimSpace(m[1])]
		if _, seen := out[name]; seen {
			continue
		}
		deg, _ := strconv.Atoi(m[2])
		min, _ := strconv.Atoi(m[4])
		sign := -1
		for k, a := range zodiacAbbr {
			if a == m[3] {
				sign = k
			}
		}
		if sign < 0 || deg > 29 || min > 59 {
			return nil, false
		}
		out[name] = float64(sign*30+deg) + float64(min)/60
	}
	for _, need := range []string{"Ascendant", "Sun", "Moon", "Mercury", "Venus", "Mars", "Jupiter", "Saturn"} {
		if _, ok := out[need]; !ok {
			return nil, false
		}
	}
	return out, true
}

// navamshaSign: 9 parts of 3°20′, counted on from Aries for the whole zodiac.
func navamshaSign(lon float64) int { return int(lon*9/30) % 12 }

// saptamshaSign: 7 parts of 4°17′; odd signs count from the sign itself, even
// signs from the 7th from it.
func saptamshaSign(lon float64) int {
	s := signOf(lon)
	part := int((lon - float64(s*30)) * 7 / 30)
	if s%2 == 0 { // index 0 = Aries = odd sign
		return (s + part) % 12
	}
	return (s + 6 + part) % 12
}

func oddSign(s int) bool { return s%2 == 0 }

func leanOfSign(s int) string {
	if oddSign(s) {
		return "boy"
	}
	return "girl"
}

func signParity(s int) string {
	if oddSign(s) {
		return "odd"
	}
	return "even"
}

var planetGender = map[string]string{"Sun": "boy", "Mars": "boy", "Jupiter": "boy", "Moon": "girl", "Venus": "girl",
	"Mercury": "neutral", "Saturn": "neutral"}

var planetOrder = []string{"Sun", "Moon", "Mars", "Mercury", "Jupiter", "Venus", "Saturn"}

// aspectsHouse: does a planet in sign from aspect sign to (whole-sign graha drishti)?
func aspectsHouse(planet string, from, to int) bool {
	d := (to-from+12)%12 + 1 // 1 = same sign
	switch {
	case d == 7:
		return true
	case planet == "Mars" && (d == 4 || d == 8):
		return true
	case planet == "Jupiter" && (d == 5 || d == 9):
		return true
	case planet == "Saturn" && (d == 3 || d == 10):
		return true
	}
	return false
}

type childSexRow struct{ indicator, position, lean string }

// childSexRows: the indicators and their leans, deterministic.
func childSexRows(lon map[string]float64) []childSexRow {
	asc := signOf(lon["Ascendant"])
	fifth := (asc + 4) % 12
	lord := signLord[fifth]
	rows := []childSexRow{
		{"5th house (children) sign", fmt.Sprintf("%s, %s sign", zodiacName[fifth], signParity(fifth)), leanOfSign(fifth)},
	}
	ls, ln := signOf(lon[lord]), navamshaSign(lon[lord])
	rows = append(rows,
		childSexRow{"5th lord " + lord + " — sign", fmt.Sprintf("%s, %s", zodiacName[ls], signParity(ls)), leanOfSign(ls)},
		childSexRow{"5th lord " + lord + " — navamsha", fmt.Sprintf("%s, %s", zodiacName[ln], signParity(ln)), leanOfSign(ln)})
	js, jn := signOf(lon["Jupiter"]), navamshaSign(lon["Jupiter"])
	rows = append(rows,
		childSexRow{"Jupiter (putra-karaka) — sign", fmt.Sprintf("%s, %s", zodiacName[js], signParity(js)), leanOfSign(js)},
		childSexRow{"Jupiter (putra-karaka) — navamsha", fmt.Sprintf("%s, %s", zodiacName[jn], signParity(jn)), leanOfSign(jn)})
	for _, p := range planetOrder {
		if signOf(lon[p]) == fifth {
			rows = append(rows, childSexRow{"Planet in the 5th: " + p, planetKind(p), planetGender[p]})
		}
	}
	for _, p := range planetOrder {
		if ps := signOf(lon[p]); ps != fifth && aspectsHouse(p, ps, fifth) {
			rows = append(rows, childSexRow{"Aspect on the 5th: " + p, fmt.Sprintf("from %s, %s", zodiacName[ps], planetKind(p)), planetGender[p]})
		}
	}
	d9asc := navamshaSign(lon["Ascendant"])
	d9fifth := (d9asc + 4) % 12
	rows = append(rows, childSexRow{"D9 5th house sign", fmt.Sprintf("%s (D9 ascendant %s), %s", zodiacName[d9fifth],
		zodiacName[d9asc], signParity(d9fifth)), leanOfSign(d9fifth)})
	d7asc := saptamshaSign(lon["Ascendant"])
	d7fifth := (d7asc + 4) % 12
	d7j := saptamshaSign(lon["Jupiter"])
	rows = append(rows,
		childSexRow{"D7 (saptamsha) 5th house sign", fmt.Sprintf("%s (D7 ascendant %s), %s", zodiacName[d7fifth],
			zodiacName[d7asc], signParity(d7fifth)), leanOfSign(d7fifth)},
		childSexRow{"D7 Jupiter sign", fmt.Sprintf("%s, %s", zodiacName[d7j], signParity(d7j)), leanOfSign(d7j)})
	return rows
}

func planetKind(p string) string {
	switch planetGender[p] {
	case "boy":
		return "male planet"
	case "girl":
		return "female planet"
	}
	return "neutral planet (not counted)"
}

// childSexTable renders the table and the total for the model; "" when the
// chart lines cannot be read (then nothing is added).
func childSexTable(chartText string) string {
	lon, ok := natalLongitudes(chartText)
	if !ok {
		return ""
	}
	rows := childSexRows(lon)
	var b strings.Builder
	b.WriteString("CHILD'S SEX — PRECOMPUTED INDICATOR TABLE (server calculation from the natal chart above; classical " +
		"Parashari rules: odd sign or navamsha = boy, even = girl; Sun, Mars, Jupiter male, Moon, Venus female, " +
		"Mercury, Saturn neutral; D9 and D7 computed from the D1 longitudes). Use it ONLY when the user asks about a " +
		"child's or a baby's sex.\n| # | Indicator | Position | Leans to |\n|---|---|---|---|\n")
	boy, girl := 0, 0
	n := 0
	for _, r := range rows {
		n++
		fmt.Fprintf(&b, "| %d | %s | %s | %s |\n", n, r.indicator, r.position, r.lean)
		switch r.lean {
		case "boy":
			boy++
		case "girl":
			girl++
		}
	}
	counted := boy + girl
	var verdict string
	switch {
	case boy > girl:
		verdict = fmt.Sprintf("%d of %d counted indicators lean to a BOY (%d to a girl) — a boy is more likely", boy, counted, girl)
	case girl > boy:
		verdict = fmt.Sprintf("%d of %d counted indicators lean to a GIRL (%d to a boy) — a girl is more likely", girl, counted, boy)
	default:
		verdict = fmt.Sprintf("%d of %d to a boy and %d of %d to a girl — an even balance, no clear lean", boy, counted, girl, counted)
	}
	fmt.Fprintf(&b, "TOTAL: %s.\n", verdict)
	b.WriteString("HOW TO USE: take the signs, the leans and the conclusion FROM THIS TABLE — do not recount or reclassify " +
		"the signs yourself. State the total as \"N of M\" and the conclusion in the user's language; in a chat you may show " +
		"the table, in a call name the two or three strongest rows and the total. Add ONE sentence that this is an " +
		"astrological tendency. This table is read from the user's own chart; offer to add the chart of the wife / the " +
		"child's mother for a fuller reading.")
	return b.String()
}

// childSexQuestion: does the user's message ask about a child's / baby's sex?
// Pairs and phrases in the app's 16 languages.
func childSexQuestion(msg string) bool {
	m := strings.ToLower(msg)
	pairs := [][2]string{
		{"boy", "girl"}, {"son", "daughter"}, {"мальчик", "девочк"}, {"сын", "доч"}, {"niño", "niña"},
		{"garçon", "fille"}, {"junge", "mädchen"}, {"maschio", "femmina"}, {"menino", "menina"}, {"男孩", "女孩"},
		{"男の子", "女の子"}, {"아들", "딸"}, {"남자", "여자"}, {"लड़का", "लड़की"}, {"ولد", "بنت"}, {"मुलगा", "मुलगी"},
		{"అబ్బాయి", "అమ్మాయి"}, {"ஆண்", "பெண்"}, {"ಗಂಡು", "ಹೆಣ್ಣು"}, {"bambino", "bambina"}, {"garçon", "fillette"},
	}
	for _, p := range pairs {
		if strings.Contains(m, p[0]) && strings.Contains(m, p[1]) {
			return true
		}
	}
	for _, ph := range []string{"baby's sex", "sex of the baby", "sex of my baby", "gender of the baby", "baby's gender",
		"gender of my baby", "child's sex", "child's gender", "sex of the child", "gender of the child", "пол ребёнка",
		"пол ребенка", "пол малыша", "sexo del bebé", "sexe du bébé", "geschlecht des babys", "sesso del bambino",
		"sexo do bebê", "胎儿性别", "宝宝性别", "赤ちゃんの性別", "아기 성별", "बच्चे का लिंग"} {
		if strings.Contains(m, ph) {
			return true
		}
	}
	return false
}

package command

import (
	"bytes"
	"encoding/hex"
	"io"
	"strings"
	"testing"

	"racal-server-go/internal/config"
	"racal-server-go/internal/crypto"
	"racal-server-go/internal/logging"
	"racal-server-go/internal/protocol"
)

var syntheticKeys = map[string]string{
	"000": "000102030405060708090a0b0c0d0e0f",
	"001": "101112131415161718191a1b1c1d1e1f",
	"002": "505152535455565758595a5b5c5d5e5f",
	"003": "202122232425262728292a2b2c2d2e2f",
	"008": "303132333435363738393a3b3c3d3e3f",
	"00A": "404142434445464748494a4b4c4d4e4f",
}

func testDispatcher(t *testing.T, headLength int) (*Dispatcher, *config.ConfiguredMasterKeyProvider) {
	t.Helper()
	provider, err := config.NewConfiguredMasterKeyProvider(syntheticKeys)
	if err != nil {
		t.Fatal(err)
	}
	logger := logging.New("json", false, 2, io.Discard)
	dispatcher, err := NewDispatcher(headLength,
		Create(provider, &config.DeterministicKeySource{}), logger)
	if err != nil {
		t.Fatal(err)
	}
	return dispatcher, provider
}

func process(t *testing.T, headLength int, payload []byte) []byte {
	t.Helper()
	dispatcher, _ := testDispatcher(t, headLength)
	response, parseError := dispatcher.Dispatch(payload, "test", "1", "test")
	if parseError != nil {
		t.Fatalf("unexpected parse error: %s", parseError.Category)
	}
	return response
}

func ascii(value []byte) string {
	return string(value)
}

func mustDecodeHex(t *testing.T, text string) []byte {
	t.Helper()
	value, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestHandshakeAndUnknownCommands(t *testing.T) {
	if got := ascii(process(t, 0, []byte("NC"))); got != "ND00" {
		t.Fatalf("NC: %q", got)
	}
	if got := ascii(process(t, 0, []byte("NO"))); got != "NP00" {
		t.Fatalf("NO: %q", got)
	}
	if got := ascii(process(t, 0, []byte("ZZ"))); got != "Z[15" {
		t.Fatalf("ZZ: %q", got)
	}
	if got := ascii(process(t, 0, []byte("A0"))); got != "A115" {
		t.Fatalf("A0: %q", got)
	}
}

func TestHeadIsEchoedBack(t *testing.T) {
	if got := ascii(process(t, 4, []byte("HEADNC"))); got != "HEADND00" {
		t.Fatalf("head echo: %q", got)
	}
}

func TestRequestShorterThanCommandIsRejected(t *testing.T) {
	dispatcher, _ := testDispatcher(t, 0)
	if _, err := dispatcher.Dispatch([]byte("N"), "test", "1", "test"); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestGeneratedDESKeyIsRecoverableUnderSyntheticLMK(t *testing.T) {
	response := process(t, 0, []byte("A00000Z"))
	if got := ascii(response[:4]); got != "A100" {
		t.Fatalf("unexpected status: %q", got)
	}
	body := ascii(response[4:])
	keyUnderLMK := mustDecodeHex(t, body[:16])
	kcv := mustDecodeHex(t, body[16:])
	provider, _ := config.NewConfiguredMasterKeyProvider(syntheticKeys)
	lmk, err := provider.KeyByType("000")
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.TripleDESDecrypt(lmk, keyUnderLMK)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 8 {
		t.Fatalf("unexpected key length: %d", len(key))
	}
	expected := mustDecodeHex(t, "2972bb044d96df28")
	if !bytes.Equal(expected, key) {
		t.Fatalf("deterministic key mismatch: %x", key)
	}
	check, err := crypto.CheckValue(key, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(check, kcv) {
		t.Fatalf("KCV mismatch: %x != %x", check, kcv)
	}
}

// deterministicFixtures 是 Java 版用同一组合成主密钥生成的固定输入响应。
// 只包含不使用随机密钥的指令，因此可以直接逐字节比对。
var deterministicFixtures = map[string]string{
	"A6_import":        "4137303031316264613239363637373039646365353939393432",
	"A8_export":        "4139303038616564646165396332356562356530326364303362",
	"CA_pin_translate": "434230303036396238303934326134373161353435623031",
	"CC_pin_translate": "434430303036396238303934326134373161353435623031",
	"E0_decrypt":       "45313030303030384c4c3999520b94d1",
	"E0_encrypt":       "453130303130303831643933326139633964666361616266",
	"M0_cbc_encrypt":   "4d31303035663935646464383864363762643939303031303531646562303631643933633365623235663935646464383864363762643939",
	"M2_cbc_decrypt":   "4d33303035663935646464383864363762643939303031303030313132323333343435353636373738383939616162626363646465656666",
	"M6_x919_generate": "4d37303034323544453234383730453634413038",
	"M8_x919_verify":   "4d393030",
	"MS_double":        "4d54303045363844383037383539373546464144",
	"MS_single":        "4d54303034333133454235433244323243314141",
}

func TestDeterministicFixturesMatchJava(t *testing.T) {
	fixtures := map[string]string{
		"A6_import":        "413630303133663030626365366531393137616632353663633039653763666463346365665a",
		"A8_export":        "413830303133663030626365366531393137616632643161376162666639373034646665355a",
		"CA_pin_translate": "43415565303636623864323366393666346366393031646462383362313835323765376431613761626666393730346466653531323232633232323638353233633438613430313031333435363738393031323334",
		"CC_pin_translate": "4343643161376162666639373034646665356431613761626666393730346466653531323962383039343261343731613534356230313031333435363738393031323334",
		"E0_decrypt":       "4530303131303436636533323337376538303635373730303030303030303030388df6a7a3feae6d34",
		"E0_encrypt":       "4530303031303436636533323337376538303635373730313030303030303030384142434445464748",
		"M0_cbc_encrypt":   "4d30303131313030413034366365333233373765383036353730313032303330343035303630373038303031303030313132323333343435353636373738383939616162626363646465656666",
		"M2_cbc_decrypt":   "4d32303131313030413034366365333233373765383036353730313032303330343035303630373038303031303531646562303631643933633365623235663935646464383864363762643939",
		"M6_x919_generate": "4d3630313033313030385838353262333664363263616435643131333638363135616635333733393135623030303834313432343334343435343634373438",
		"M8_x919_verify":   "4d383031303331303038583835326233366436326361643564313133363836313561663533373339313562303030383431343234333434343534363437343834323544453234383730453634413038",
		"MS_double":        "4d5330313131583835326233366436326361643564313133363836313561663533373339313562303031303030303130323033303430353036303730383039306130623063306430653066",
		"MS_single":        "4d533030303035356261376463626534356231356335303030384142434445464748",
	}
	for name, payloadHex := range fixtures {
		payload := mustDecodeHex(t, payloadHex)
		response := process(t, 0, payload)
		expected := mustDecodeHex(t, deterministicFixtures[name])
		if !bytes.Equal(response, expected) {
			t.Fatalf("%s response mismatch:\n got %x\nwant %x", name, response, expected)
		}
	}
}

// randomFixtures 使用确定性随机源，因此也可以和 Java 逐字节比对。
var randomFixtures = map[string]string{
	"A0_double":          "41313030586334623862633762616565663831643631623730353164326363323235396661366535653232",
	"A0_double_with_zmk": "41313030586334623862633762616565663831643631623730353164326363323235396661583439316237666666356662343532343561623333636434393737363061323033366535653232",
	"A0_single":          "4131303063346238626337626165656638316436663637373834",
	"A0_single_with_zmk": "413130306334623862633762616565663831643666366533323362316364366130383364663637373834",
	"A0_tmk_with_zmk":    "41313030553935336365623761633834343964323336323764633330643436363431343133553439316237666666356662343532343561623333636434393737363061323033366535653232",
	"FI_double":          "464a303058663665333233623163643661303833643533396438336138356331333033383958666531393532643737313930356362636137383564336630396665343536623436653565323239306561646136306435",
	"FI_single":          "464a30306636653332336231636436613038336438663934623332396538636538666530663637373834",
	"HA_tak":             "48423030553961366235306563633165633738623636616335336230353366636533346361556430333334636537663539643531393564336165663762646330303335363134366535653232",
	"HC_tpk":             "48443030553961366235306563633165633738623636616335336230353366636533346361553935336365623761633834343964323336323764633330643436363431343133366535653232",
	"IA_double":          "4942303058343931623766666635666234353234356162333363643439373736306132303358353539616464666436373038626338303066633566366637303131376336343936653565323239306561646136306435",
	"IA_single":          "494230306636653332336231636436613038336435353961646466643637303862633830663637373834",
}

func TestRandomFixturesMatchJava(t *testing.T) {
	payloads := map[string]string{
		"A0_double":          "41303030303058",
		"A0_double_with_zmk": "41303130303058583366303062636536653139313761663237393462343063336665636331623661",
		"A0_single":          "4130303030305a",
		"A0_single_with_zmk": "4130313030305a33663030626365366531393137616632",
		"A0_tmk_with_zmk":    "413031303032553b3055336630306263653665313931376166323739346234306333666563633162366155",
		"FI_double":          "464931336630306263653665313931376166323b585830",
		"FI_single":          "464930336630306263653665313931376166323b5a5a31",
		"HA_tak":             "48415565303636623864323366393666346366393031646462383362313835323765373b555531",
		"HC_tpk":             "48435565303636623864323366393666346366393031646462383362313835323765373b555531",
		"IA_double":          "494133663030626365366531393137616632373934623430633366656363316236613b585830",
		"IA_single":          "4941336630306263653665313931376166323b5a5a31",
	}
	for name, payloadHex := range payloads {
		response := process(t, 0, mustDecodeHex(t, payloadHex))
		expected := mustDecodeHex(t, randomFixtures[name])
		if !bytes.Equal(response, expected) {
			t.Fatalf("%s response mismatch:\n got %x\nwant %x", name, response, expected)
		}
	}
}

func TestAllSeventeenCommandCodesAreRegisteredAndRemovedReturn15(t *testing.T) {
	dispatcher, _ := testDispatcher(t, 0)
	codes := []string{
		"NC", "NO",
		"A0", "A6", "A8", "IA", "FI", "HC", "HA",
		"CA", "CC",
		"MS", "M6", "M8",
		"E0", "M0", "M2",
	}
	for _, code := range codes {
		response, parseError := dispatcher.Dispatch([]byte(code), "test", "1", "test")
		if parseError != nil {
			t.Fatalf("%s: %v", code, parseError)
		}
		if len(response) < 2 || response[0] != code[0] {
			t.Fatalf("%s: unexpected response %x", code, response)
		}
	}
	removedCases := []struct {
		code string
		want string
	}{
		{"MU", "MV15"},
		{"SE", "SF15"},
		{"L0", "L115"},
		{"L6", "L715"},
		{"SA", "SB15"},
		{"CS", "CT15"},
		{"SS", "ST15"},
		{"M4", "M515"},
	}
	for _, tc := range removedCases {
		resp := process(t, 0, []byte(tc.code))
		if ascii(resp) != tc.want {
			t.Fatalf("removed command %s expected %q, got %q", tc.code, tc.want, resp)
		}
	}
}

func TestMalformedCommandReturns15(t *testing.T) {
	for _, payload := range []string{"A6_import_bad", "MS_bad", "MS_block0_empty", "MS_block3_empty"} {
		var response []byte
		switch payload {
		case "A6_import_bad":
			response = process(t, 0, []byte("A6999"))
		case "MS_bad":
			body := []byte("MS0000")
			body = append(body, []byte(strings.Repeat("0", 16))...)
			body = append(body, []byte("zzzz")...)
			response = process(t, 0, body)
		case "MS_block0_empty":
			response = process(t, 0, []byte("MS000055ba7dcbe45b15c50000"))
		case "MS_block3_empty":
			response = process(t, 0, []byte("MS300055ba7dcbe45b15c511223344556677880000"))
		}
		if got := ascii(response[2:4]); got != "15" {
			t.Fatalf("%s expected 15, got %q (%x)", payload, got, response)
		}
	}
}

func TestM8AndMSBlock3Verification(t *testing.T) {
	zak := "X852b36d62cad5d11368615af5373915b"
	iv := "1122334455667788"

	if got := ascii(process(t, 0, []byte("M801131008"+zak+"00084142434445464748"+"425DE248"))); got != "M900" {
		t.Fatalf("M8 4B valid: got %q", got)
	}
	if got := ascii(process(t, 0, []byte("M801131008"+zak+"00084142434445464748"+"00000000"))); got != "M915" {
		t.Fatalf("M8 4B wrong: got %q", got)
	}
	if got := ascii(process(t, 0, []byte("M801031008"+zak+"00084142434445464748"+"0000000000000000"))); got != "M915" {
		t.Fatalf("M8 8B wrong: got %q", got)
	}

	m6Resp := ascii(process(t, 0, []byte("M631032008"+zak+iv+"0003414243")))
	if !strings.HasPrefix(m6Resp, "M700") {
		t.Fatalf("M6 mode 3 failed: %q", m6Resp)
	}
	mac := m6Resp[4:]
	if got := ascii(process(t, 0, []byte("M831032008"+zak+iv+"0003414243"+mac))); got != "M900" {
		t.Fatalf("M8 mode 3 valid: got %q", got)
	}
	if got := ascii(process(t, 0, []byte("M831032008"+zak+iv+"0003414243"+"0000000000000000"))); got != "M915" {
		t.Fatalf("M8 mode 3 wrong: got %q", got)
	}

	msBlock3 := ascii(process(t, 0, []byte("MS300055ba7dcbe45b15c511223344556677880003ABC")))
	if !strings.HasPrefix(msBlock3, "MT00") || len(msBlock3) != 20 {
		t.Fatalf("MS block 3 failed: %q", msBlock3)
	}
}

func TestEmptyPayloadAndTooLongResponseClose(t *testing.T) {
	dispatcher, _ := testDispatcher(t, 0)
	if _, parseError := dispatcher.Dispatch(nil, "test", "1", "test"); parseError == nil {
		t.Fatal("空 payload 应返回解析错误")
	} else if parseError.Category != "payload-shorter-than-head-and-command" {
		t.Fatalf("unexpected category: %s", parseError.Category)
	}

	logger := logging.New("json", false, 2, io.Discard)
	tooLong, err := NewDispatcher(0, map[string]Handler{
		"ZZ": func(*protocol.Request, *Trace) ([]byte, error) {
			return make([]byte, protocol.MaxPayloadLength), nil
		},
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	if _, parseError := tooLong.Dispatch([]byte("ZZ"), "test", "1", "test"); parseError == nil {
		t.Fatal("超长响应应返回解析错误")
	} else if parseError.Category != "response-too-long" {
		t.Fatalf("unexpected category: %s", parseError.Category)
	}
}

func TestProtocolFrameEncoder(t *testing.T) {
	frame, err := protocol.EncodeFrame([]byte("ND00"))
	if err != nil {
		t.Fatal(err)
	}
	expected := []byte{0, 4, 'N', 'D', '0', '0'}
	if !bytes.Equal(frame, expected) {
		t.Fatalf("unexpected frame: %x", frame)
	}
}

func TestDispatcherDebugLoggingAndCryptoTraceLevel(t *testing.T) {
	var out bytes.Buffer
	logger := logging.NewWithLevel("text", logging.LevelDebug, 2, &out)
	provider, err := config.NewConfiguredMasterKeyProvider(syntheticKeys)
	if err != nil {
		t.Fatal(err)
	}
	commands := Create(provider, &config.DeterministicKeySource{})
	commands["BX"] = func(*protocol.Request, *Trace) ([]byte, error) {
		return []byte{0x80, 0x01}, nil
	}
	dispatcher, err := NewDispatcher(0, commands, logger)
	if err != nil {
		t.Fatal(err)
	}

	if _, parseErr := dispatcher.Dispatch([]byte("NC"), "c1", "1", "t"); parseErr != nil {
		t.Fatal(parseErr)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 debug lines for NC, got %d: %q", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `racal request connection=c1 code=NC length=2 text="NC"`) || strings.Contains(lines[0], "hex=") {
		t.Fatalf("unexpected request log: %s", lines[0])
	}
	if !strings.Contains(lines[1], `racal response connection=c1 code=ND status=00 outcome=ok length=4 text="ND00"`) || strings.Contains(lines[1], "hex=") {
		t.Fatalf("unexpected response log: %s", lines[1])
	}

	out.Reset()
	if _, parseErr := dispatcher.Dispatch([]byte("BX"), "c1", "2", "t"); parseErr != nil {
		t.Fatal(parseErr)
	}
	lines = strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], "hex=425930308001") || strings.Contains(lines[1], "text=") {
		t.Fatalf("expected hex-only binary response log, got %q", out.String())
	}

	// racal.crypto should be suppressed at DEBUG and emitted at TRACE.
	out.Reset()
	if _, parseErr := dispatcher.Dispatch([]byte("A00001U"), "c1", "3", "t"); parseErr != nil {
		t.Fatal(parseErr)
	}
	if strings.Contains(out.String(), "racal.crypto") {
		t.Fatalf("racal.crypto must not log at DEBUG: %q", out.String())
	}

	out.Reset()
	traceLogger := logging.NewWithLevel("text", logging.LevelTrace, 2, &out)
	traceDispatcher, err := NewDispatcher(0, commands, traceLogger)
	if err != nil {
		t.Fatal(err)
	}
	if _, parseErr := traceDispatcher.Dispatch([]byte("A00001U"), "c1", "4", "t"); parseErr != nil {
		t.Fatal(parseErr)
	}
	if !strings.Contains(out.String(), "racal.crypto") {
		t.Fatalf("racal.crypto should log at TRACE: %q", out.String())
	}
}

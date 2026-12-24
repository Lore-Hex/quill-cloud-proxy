package batch

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The jobs of testdata/sealed-batches/gateway/pool-job.json. Clients test with
// them that they understand what a gateway sends: its answer to a sealed Pool
// create, a read while the job runs, and the read of the finished job. They are
// made here, by the gateways of storage_sealed_pool_whole_test.go, with the
// epoch and the result keys of the other sets in that directory.

const (
	sharedSets    = "../../../testdata/sealed-batches/"
	sharedPoolJob = sharedSets + "gateway/pool-job.json"
	howToRewrite  = "go test ./internal/batch -run '^TestSharedPoolJobs$' -update-pool-job"
)

var updatePoolJob = flag.Bool("update-pool-job", false, "rewrite testdata/sealed-batches/gateway/pool-job.json")

type sharedPoolJobs struct {
	Set   string            `json:"set"`
	About string            `json:"about"`
	Cases []*sharedPoolCase `json:"cases"`
}

// newSharedPoolJobs is the file without its cases.
func newSharedPoolJobs() sharedPoolJobs {
	return sharedPoolJobs{
		Set: "gateway's Pool jobs",
		About: "Two Pool jobs from their create to what their client reads. The gateway's own create, worker and read made them, " +
			"with epochs.json's \"epoch\" and the result keys of answers.json's cases pool-x25519 and pool-xwing. " +
			"In pool-x25519-expired the order was filled for two of three requests; request 1 was run twice, and the summary names " +
			"the second run. In pool-xwing-refused the account had too little credit for the order. A client that knows a case's " +
			"job file accepts read_response_json, and finds what expect says. runs_in_store is what the gateway's store had, which no " +
			"client sees.",
	}
}

// sharedPoolCase is one job of the file. Its members up to CreateBody are the
// client's, and the others came from the gateway.
type sharedPoolCase struct {
	Name           string          `json:"name"`
	Kind           string          `json:"kind"`
	BatchID        string          `json:"batch_id"`
	Header         []byte          `json:"header_b64"`
	HeaderHash     string          `json:"header_hash_hex"`
	Enc            []byte          `json:"enc_b64"`
	Count          int64           `json:"count"`
	Epoch          string          `json:"epoch"`
	SigningKey     string          `json:"signing_key"`
	ResultKey      sharedResultKey `json:"result_key"`
	APIKeyPreimage string          `json:"api_key_preimage"`
	CustomIDs      []string        `json:"custom_ids"`
	CreateBody     string          `json:"create_body_json"`

	CreateResponse  string           `json:"create_response_json"`
	RunningResponse string           `json:"running_response_json"`
	ReadResponse    string           `json:"read_response_json"`
	RunsInStore     [][]string       `json:"runs_in_store"`
	Expect          sharedPoolExpect `json:"expect"`
}

type sharedResultKey struct {
	Suite      string `json:"suite"`
	SeedHex    string `json:"seed_hex"`
	PrivateHex string `json:"private_hex"`
	Public     []byte `json:"public_b64"`
}

// sharedPoolExpect is what a client finds.
type sharedPoolExpect struct {
	Running     sharedPoolRunning  `json:"running"`
	Status      string             `json:"status"`
	Completed   int64              `json:"completed"`
	Failed      int64              `json:"failed"`
	Usage       sharedPoolUsage    `json:"usage"`
	CreatedAt   int64              `json:"created_at"`
	FinalizedAt int64              `json:"finalized_at"`
	EndedAt     int64              `json:"ended_at"`
	Answers     []sharedPoolAnswer `json:"answers"`
}

type sharedPoolRunning struct {
	Status    string `json:"status"`
	Completed int    `json:"completed"`
	Failed    int    `json:"failed"`
}

type sharedPoolUsage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	CostMicrodollars int64 `json:"cost_microdollars"`
}

type sharedPoolAnswer struct {
	Index     int64  `json:"index"`
	CustomID  string `json:"custom_id"`
	Run       string `json:"run"`
	Plaintext string `json:"plaintext"`
}

// sharedEpoch is "epoch" of epochs.json.
type sharedEpoch struct {
	Record struct {
		EpochID      string `json:"epoch_id"`
		CreatedAt    int64  `json:"created_at"`
		SealNotAfter int64  `json:"seal_not_after"`
		OpenNotAfter int64  `json:"open_not_after"`
	} `json:"record"`
	Suites map[string]struct {
		PrivateHex string `json:"private_hex"`
		ID         string `json:"id"`
	} `json:"suites"`
	ResultSigning struct {
		SeedHex string `json:"seed_hex"`
	} `json:"result_signing"`
}

// sharedPoolWays are the two jobs: how each one goes, from its create on.
var sharedPoolWays = []struct {
	name, suite string
	requests    int
	// resultKeyOf is the case of answers.json that has the result key.
	resultKeyOf string
	way         func(t *testing.T, w *poolWay) (create, running, read []byte)
}{
	{"pool-x25519-expired", sealedfmt.SuiteX25519, 3, "pool-x25519", expiredPoolJob},
	{"pool-xwing-refused", sealedfmt.SuiteXWing, 2, "pool-xwing", refusedPoolJob},
}

// The file says what a client finds in it, and it is what the gateway makes
// today: the test sends each create of the file to it again. With
// -update-pool-job it first seals new creates and writes the file.
func TestSharedPoolJobs(t *testing.T) {
	var epochs struct {
		Epochs map[string]sharedEpoch `json:"epochs"`
	}
	readSharedSet(t, "epochs.json", &epochs)
	epoch := epochs.Epochs["epoch"]
	if *updatePoolJob {
		epoch.writeJobs(t)
	}

	raw, err := os.ReadFile(sharedPoolJob)
	if err != nil {
		t.Fatal(err)
	}
	var file sharedPoolJobs
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	form := newSharedPoolJobs()
	form.Cases = file.Cases
	if !bytes.Equal(encodeShared(t, form), raw) || len(file.Cases) != len(sharedPoolWays) {
		t.Fatalf("%s is not in the form that this test writes: %s", sharedPoolJob, howToRewrite)
	}
	for i, job := range sharedPoolWays {
		t.Run(job.name, func(t *testing.T) {
			c := file.Cases[i]
			if c.Name != job.name || c.Kind != string(format3.KindPool) || c.Epoch != epoch.Record.EpochID || c.SigningKey != "epoch" ||
				c.Count != int64(job.requests) || c.ResultKey.Suite != job.suite || c.sealing(t).Header.Suite != job.suite {
				t.Fatalf("case %d is another job: %+v", i, c)
			}
			if key := sharedResultKeyOf(t, job.resultKeyOf); !reflect.DeepEqual(c.ResultKey, key) {
				t.Errorf("the result key is %+v\n%s has %+v", c.ResultKey, job.resultKeyOf, key)
			}
			if found := epoch.clientFinds(t, c); !reflect.DeepEqual(found, c.Expect) {
				t.Errorf("a client finds %+v\nthe file says %+v", found, c.Expect)
			}
			made := *c
			epoch.runJob(t, &made, job.way)
			if got, want := made.form(t), c.form(t); got != want {
				t.Errorf("the gateway makes\n%s\nand the file has\n%s\nIf that is meant: %s", got, want, howToRewrite)
			}
		})
	}
}

// writeJobs makes the file anew.
func (e sharedEpoch) writeJobs(t *testing.T) {
	t.Helper()
	file := newSharedPoolJobs()
	for _, job := range sharedPoolWays {
		c := &sharedPoolCase{
			Name: job.name, Kind: string(format3.KindPool), Count: int64(job.requests),
			Epoch: e.Record.EpochID, SigningKey: "epoch", APIKeyPreimage: "owner", ResultKey: sharedResultKeyOf(t, job.resultKeyOf),
		}
		requests := poolWayRequests(job.requests)
		for _, request := range requests {
			c.CustomIDs = append(c.CustomIDs, customIDOf(t, request))
		}
		ring, block := e.newWay(t, job.suite).sealed, sealedPoolTestBlock
		body, sealing, _ := makeSealedCreate(t, ring, "/v1/chat/completions", sealedPoolTestModel, []byte(block), poolTermsOf(t, block), requests,
			func(h *sealedfmt.Header) {
				h.Suite, h.ResultSuite, h.ResultKey = job.suite, job.suite, c.ResultKey.Public
			})
		header, err := sealing.Header.Encode()
		if err != nil {
			t.Fatal(err)
		}
		c.BatchID, c.Header, c.HeaderHash, c.Enc = sealing.ID, header, hex.EncodeToString(sealing.HeaderHash[:]), sealing.Enc
		c.CreateBody = string(body)
		e.runJob(t, c, job.way)
		file.Cases = append(file.Cases, c)
	}
	if err := os.WriteFile(sharedPoolJob, encodeShared(t, file), 0o600); err != nil {
		t.Fatal(err)
	}
}

// sharedResultKeyOf is the result key of the case of answers.json with that name.
func sharedResultKeyOf(t *testing.T, name string) sharedResultKey {
	t.Helper()
	var answers struct {
		Cases []struct {
			Name      string          `json:"name"`
			ResultKey sharedResultKey `json:"result_key"`
		} `json:"cases"`
	}
	readSharedSet(t, "answers.json", &answers)
	for _, c := range answers.Cases {
		if c.Name == name {
			return c.ResultKey
		}
	}
	t.Fatalf("answers.json has no case %s", name)
	return sharedResultKey{}
}

// newWay is a way on which the gateways hold the epoch, with its sealing key of
// that suite, at a time at which clients seal to it.
func (e sharedEpoch) newWay(t *testing.T, suite string) *poolWay {
	t.Helper()
	id, ok := format3.ParseEpochID(e.Record.EpochID)
	if !ok {
		t.Fatalf("the epoch's id: %q", e.Record.EpochID)
	}
	key, err := sharedKEM(suite).NewPrivateKey(unhexShared(t, e.Suites[suite].PrivateHex))
	if err != nil {
		t.Fatal(err)
	}
	w := newPoolWayWithoutACreate(t)
	w.sealed.epoch = HeldEpoch{ID: id, CreatedAt: e.Record.CreatedAt, SealNotAfter: e.Record.SealNotAfter, OpenNotAfter: e.Record.OpenNotAfter}
	w.sealed.suite, w.sealed.sealingKey, w.sealed.keyID = suite, key, e.Suites[suite].ID
	w.sealed.signingKey = e.signingKey(t)
	w.keys.epochs[id] = true
	w.keys.setOpenNotAfter(id, e.Record.OpenNotAfter)
	w.waitTo(t, e.Record.CreatedAt+100_000)
	// The times of the example are those of one clock.
	w.serviceClock.advance(-sealedServiceAhead)
	return w
}

func (e sharedEpoch) signingKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(unhexShared(t, e.ResultSigning.SeedHex))
}

// runJob sends the case's create to a gateway and fills in what comes of it.
func (e sharedEpoch) runJob(t *testing.T, c *sharedPoolCase, way func(*testing.T, *poolWay) (create, running, read []byte)) {
	t.Helper()
	w := e.newWay(t, c.sealing(t).Header.Suite)
	w.hasSealed(t, []byte(c.CreateBody), c.sealing(t), c.resultKey(t))
	create, running, read := way(t, w)
	c.CreateResponse, c.RunningResponse, c.ReadResponse = string(create), string(running), string(read)
	c.RunsInStore = w.runsInStore(t)
	c.Expect = e.clientFinds(t, c)
}

// expiredPoolJob is a job of three items. The first one is answered in a portion
// of its own. The gateway stops when it has stored the answer of the second one,
// before the job's record names it, and another gateway runs that item again.
// Nobody takes the third one before the order's time is over.
func expiredPoolJob(t *testing.T, w *poolWay) (create, running, read []byte) {
	b := w.open(t, 1, 1)
	first, second := w.start(t, "gateway-1", true), w.start(t, "gateway-2", true)
	create = first.accepts(t)
	first.waitAuctionWorkerIdle()
	b.match()
	first.goRound(t)
	running = w.readWhile(t, second, StatusInProgress, RequestCounts{Total: 3, Completed: 1})

	stored, stopped := make(chan struct{}), make(chan struct{})
	w.hooks.setAfterPut(func(name string) error {
		if !strings.HasPrefix(name, w.answers()+"00000001/") {
			return nil
		}
		close(stored)
		<-stopped
		return errGatewayStopped
	})
	b.match()
	first.beginRound(t)
	reached(t, stored)
	w.hooks.setAfterPut(nil)
	first.end()
	close(stopped)
	first.stop(t)
	if named := w.named(); named[0] == "" || named[1] != "" {
		t.Fatalf("control: the record names %q", named)
	}
	// Until its lease is over, the job is the first gateway's.
	w.wait(t, 2*time.Minute)
	for range 5 {
		if second.goRound(t); w.named()[1] != "" {
			break
		}
	}
	w.waitTo(t, w.deadline())
	second.goRoundUntilTheEnd(t)
	if want := map[int]int{0: 1, 1: 2}; !maps.Equal(b.runs, want) || b.charged == 0 {
		t.Fatalf("the items ran %v times, want %v; charged %d", b.runs, want, b.charged)
	}
	return create, running, w.requireRead(t, second, sealedPoolEnd{
		status: StatusExpired, codes: []string{"", "", sealedNotRunCode},
		prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens, cost: b.charged,
	})
}

// refusedPoolJob is a job of two items whose account has too little credit. The
// client reads it once before the book has said so.
func refusedPoolJob(t *testing.T, w *poolWay) (create, running, read []byte) {
	asked, goOn := make(chan struct{}), make(chan struct{})
	letGo := sync.OnceFunc(func() { close(goOn) })
	defer letGo()
	refuse := w.placed("rejected", nil)
	w.orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		close(asked)
		<-goOn
		return refuse(ctx, req)
	}
	g := w.start(t, "gateway-1", true)
	create = g.accepts(t)
	reached(t, asked)
	running = w.readWhile(t, g, StatusValidating, RequestCounts{Total: 2})
	w.wait(t, 2*time.Second)
	letGo()
	g.waitAuctionWorkerIdle()
	return create, running, w.requireRead(t, g, sealedPoolEnd{status: StatusFailed, codes: []string{sealedPoolBalanceCode, sealedPoolBalanceCode}})
}

// accepts sends the client's create to the gateway and returns the body of the
// answer. It does not wait for the work that the create starts.
func (g *poolGateway) accepts(t *testing.T) []byte {
	t.Helper()
	answer := g.CreateSealedAnswer(t.Context(), "owner", g.way.body)
	if status, _ := g.way.answered(t, answer); status != http.StatusAccepted {
		t.Fatalf("the create is answered %d", status)
	}
	return slices.Clone(answer.Body)
}

// readWhile reads the running job and returns the body of the answer.
func (w *poolWay) readWhile(t *testing.T, g *poolGateway, status string, counts RequestCounts) []byte {
	t.Helper()
	body := readSealedRunning(t, g.Service, "owner", sealedReadHeadersOf(w.sealing), w.id)
	if shown := w.handedOn(t, body); shown.Status != status || shown.RequestCounts != counts {
		t.Fatalf("the read shows %+v, want %s and %+v", shown, status, counts)
	}
	return body
}

// runsInStore are the runs of each item whose answers the store has, in the
// order in which they were written.
func (w *poolWay) runsInStore(t *testing.T) [][]string {
	t.Helper()
	stored, _, err := w.store.List(t.Context(), w.answers(), 100, "")
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(stored, func(a, b ObjectMeta) int { return cmp.Compare(a.Generation, b.Generation) })
	runs := make([][]string, w.sealing.Header.Count)
	for _, object := range stored {
		item, run, _ := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(object.Name, w.answers()), ".json"), "/")
		index, err := strconv.Atoi(item)
		if err != nil {
			t.Fatal(err)
		}
		runs[index] = append(runs[index], run)
	}
	return runs
}

// sealing is the job as its client knows it from its create.
func (c *sharedPoolCase) sealing(t *testing.T) sealedfmt.Batch {
	t.Helper()
	batch, err := sealedfmt.NewBatch(c.Header, c.Enc)
	if err != nil || batch.ID != c.BatchID || hex.EncodeToString(batch.HeaderHash[:]) != c.HeaderHash ||
		batch.Header.Count != c.Count || int64(len(c.CustomIDs)) != c.Count || batch.Header.Owner != trustedrouter.LookupHash(c.APIKeyPreimage) ||
		batch.Header.ResultSuite != c.ResultKey.Suite || !bytes.Equal(batch.Header.ResultKey, c.ResultKey.Public) {
		t.Fatalf("%s: the header is not the case's: %+v, %v", c.Name, batch, err)
	}
	return batch
}

// resultKey is the client's key, made from the seed that its job file has.
func (c *sharedPoolCase) resultKey(t *testing.T) hpke.PrivateKey {
	t.Helper()
	key, err := sharedKEM(c.ResultKey.Suite).DeriveKeyPair(unhexShared(t, c.ResultKey.SeedHex))
	if err != nil {
		t.Fatal(err)
	}
	listed, err := sharedKEM(c.ResultKey.Suite).NewPrivateKey(unhexShared(t, c.ResultKey.PrivateHex))
	if public := c.ResultKey.Public; err != nil || !bytes.Equal(key.PublicKey().Bytes(), public) || !bytes.Equal(listed.PublicKey().Bytes(), public) {
		t.Fatalf("%s: the parts of the result key do not fit, %v", c.Name, err)
	}
	return key
}

// clientFinds makes a client's checks of the case and returns what it finds.
func (e sharedEpoch) clientFinds(t *testing.T, c *sharedPoolCase) sharedPoolExpect {
	t.Helper()
	sealing, public := c.sealing(t), e.signingKey(t).Public().(ed25519.PublicKey)
	for _, body := range []string{c.CreateResponse, c.RunningResponse} {
		if _, err := sealedfmt.CheckHandedOn([]byte(body), sealing, public); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
	}
	var running Batch
	if err := json.Unmarshal([]byte(c.RunningResponse), &running); err != nil {
		t.Fatal(err)
	}
	signed, answers, err := sealedfmt.ReadResponseParts([]byte(c.ReadResponse))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := format3.ParseEpochID(c.Epoch)
	opened, err := sealedfmt.CheckFinished(signed, answers, sealing, id, c.resultKey(t), public)
	if err != nil {
		t.Fatal(err)
	}
	summary, err := sealedfmt.ParseSummary(signed)
	if err != nil {
		t.Fatal(err)
	}
	found := sharedPoolExpect{
		Running: sharedPoolRunning{running.Status, running.RequestCounts.Completed, running.RequestCounts.Failed},
		Status:  summary.Status, Completed: summary.Completed, Failed: summary.Failed,
		Usage:     sharedPoolUsage{summary.Usage.PromptTokens, summary.Usage.CompletionTokens, summary.Usage.CostMicrodollars},
		CreatedAt: summary.CreatedAt, FinalizedAt: summary.FinalizedAt, EndedAt: summary.EndedAt,
	}
	// Both jobs are finished before their hard end, so these are one time.
	if found.EndedAt != found.FinalizedAt {
		t.Fatalf("%s ended at %d and was finished at %d", c.Name, found.EndedAt, found.FinalizedAt)
	}
	for _, answer := range opened {
		customID := customIDOf(t, answer.Plaintext)
		if customID != c.CustomIDs[answer.Index] {
			t.Fatalf("answer %d is %s's, want %s", answer.Index, customID, c.CustomIDs[answer.Index])
		}
		found.Answers = append(found.Answers, sharedPoolAnswer{answer.Index, customID, answer.Run, string(answer.Plaintext)})
	}
	return found
}

// newEachTime is what a gateway seals with new randomness, the signatures over
// it, and the time at which it came to finish the job.
var newEachTime = regexp.MustCompile(`"(enc|ciphertext|sig|finalized_at|ended_at)"(: ?)(?:"[^"]*"|[0-9]+)`)

// form is all that came from the gateway, as text, without what is new each
// time. The names of the runs come from the store: each run is called by its
// place in RunsInStore instead.
func (c *sharedPoolCase) form(t *testing.T) string {
	t.Helper()
	var names []string
	for _, run := range slices.Concat(c.RunsInStore...) {
		if !sealedfmt.ValidRun(run) {
			t.Fatalf("%s: %q is no name of a run", c.Name, run)
		}
		names = append(names, strconv.Quote(run), fmt.Sprintf(`"run %d"`, len(names)/2))
	}
	said, runs := encodeShared(t, c.Expect), encodeShared(t, c.RunsInStore)
	text := strings.Join([]string{c.CreateResponse, c.RunningResponse, c.ReadResponse, string(said), string(runs)}, "\n")
	return strings.NewReplacer(names...).Replace(newEachTime.ReplaceAllString(text, `"${1}"${2}0`))
}

func sharedKEM(suite string) hpke.KEM {
	if suite == sealedfmt.SuiteXWing {
		return hpke.MLKEM768X25519()
	}
	return hpke.DHKEM(ecdh.X25519())
}

func customIDOf(t *testing.T, plaintext []byte) string {
	t.Helper()
	var item struct {
		CustomID string `json:"custom_id"`
	}
	if err := json.Unmarshal(plaintext, &item); err != nil || item.CustomID == "" {
		t.Fatalf("no custom_id in %s: %v", plaintext, err)
	}
	return item.CustomID
}

func unhexShared(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func readSharedSet(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile(sharedSets + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// encodeShared writes a set as the others in the directory are written.
func encodeShared(t *testing.T, v any) []byte {
	t.Helper()
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", " ")
	if err := encoder.Encode(v); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// Copyright © 2022-2026 Obol Labs Inc. Licensed under the terms of a Business Source License 1.1

package pq

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"math/bits"
	"slices"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
	"github.com/libp2p/go-msgio/pbio"

	"github.com/obolnetwork/charon/app/errors"
	"github.com/obolnetwork/charon/app/log"
	"github.com/obolnetwork/charon/app/version"
	"github.com/obolnetwork/charon/app/z"
	pb "github.com/obolnetwork/charon/dkg/dkgpb/v1"
	"github.com/obolnetwork/charon/eth2util"
	"github.com/obolnetwork/charon/p2p"
)

// TestProtocolID is the libp2p protocol of the bulk transfers of `charon alpha pq test`. A transfer is one stream of
// length-delimited TlxmssFrame messages as in the ceremony, ending with a done frame and a half close, answered by
// one length-delimited TlxmssTestResult of the receiver.
const TestProtocolID protocol.ID = "/charon/dkg/tlxmss-test/0.1.0"

const (
	// checkFrameWords is the payload of a transfer frame, 1 MiB.
	checkFrameWords = 1 << 17
	checkStepWait   = 10 * time.Minute
)

// CheckConfig is the configuration of `charon alpha pq test`.
type CheckConfig struct {
	DefFile             string
	LockFile            string
	NoVerify            bool
	DataDir             string
	P2P                 p2p.Config
	Log                 log.Config
	ExecutionEngineAddr string
	MonitoringAddr      string
	ReportFile          string

	// Leaves, Validators and Threshold are the planned ceremony, as the --pq-* flags of charon alpha pq dkg.
	Leaves     uint32
	Validators int
	Threshold  int

	// TransferBytes is the bulk transfer size to each peer over a direct connection.
	TransferBytes int64
	// RelayTransferBytes is the transfer size to a peer reached only via a relay, as relays limit circuit data.
	RelayTransferBytes int64
	// RTTSamples is the number of pings per peer.
	RTTSamples int
	// DirectTimeout bounds the attempt to upgrade a relayed connection to a direct one.
	DirectTimeout time.Duration
	// Timeout bounds the whole test.
	Timeout time.Duration

	// MaxHours is the time budget of the ceremony; 0 disables the go/no-go on time.
	MaxHours float64
	// RequireDirect fails the test if a peer is reachable only via a relay.
	RequireDirect bool

	// BytesPerLeaf, ComputeMsPerLeaf and BatchesInFlight override the model of the estimate.
	BytesPerLeaf     uint64
	ComputeMsPerLeaf float64
	BatchesInFlight  int

	TestConfig TestConfig
}

// CheckReport is the JSON report of `charon alpha pq test`.
type CheckReport struct {
	DefinitionHash string      `json:"definition_hash"`
	OperatorIndex  int         `json:"operator_index"`
	PeerName       string      `json:"peer_name"`
	CharonVersion  string      `json:"charon_version"`
	Threshold      int         `json:"threshold"`
	Operators      int         `json:"operators"`
	Leaves         uint32      `json:"leaves"`
	Validators     int         `json:"validators"`
	StartedAt      time.Time   `json:"started_at"`
	FinishedAt     time.Time   `json:"finished_at"`
	Host           ReportHost  `json:"host"`
	Peers          []CheckPeer `json:"peers"`
	// AggregateUploadBps is the sum of the upload rates to all peers, measured at the same time.
	AggregateUploadBps float64   `json:"aggregate_upload_bytes_per_second"`
	Estimate           *Estimate `json:"estimate,omitempty"`
	Go                 bool      `json:"go"`
	Problems           []string  `json:"problems"`
	Error              string    `json:"error,omitempty"`
}

// CheckPeer are the link measurements to one peer.
type CheckPeer struct {
	Index         int       `json:"index"`
	PeerID        string    `json:"peer_id"`
	Name          string    `json:"name"`
	Connection    string    `json:"connection"` // direct or relay
	RemoteAddr    string    `json:"remote_addr,omitempty"`
	RTTMillis     []float64 `json:"rtt_ms_samples"`
	RTTMinMs      float64   `json:"rtt_min_ms"`
	RTTMedianMs   float64   `json:"rtt_median_ms"`
	RTTP90Ms      float64   `json:"rtt_p90_ms"`
	UploadBytes   uint64    `json:"upload_bytes"`
	UploadBps     float64   `json:"upload_bytes_per_second"`
	DownloadBytes uint64    `json:"download_bytes"`
	DownloadBps   float64   `json:"download_bytes_per_second"`
	// Security is the libp2p security protocol of the upload stream; Hybrid is true if p2p.RequireHybrid accepted the
	// streams in both directions (X25519MLKEM768 key exchange), as the ceremony requires.
	Security string `json:"security"`
	Hybrid   bool   `json:"hybrid_pq"`
	Error    string `json:"error,omitempty"`
}

// transfer is the outcome of one bulk transfer, measured by its receiver.
type transfer struct {
	bytes uint64
	// timed are the bytes after the first frame, received in dur.
	timed uint64
	dur   time.Duration
	// security is the security protocol of the stream's connection, and hybrid whether p2p.RequireHybrid accepted it.
	security string
	hybrid   bool
	err      error
}

func (t transfer) rate() float64 {
	if t.dur <= 0 {
		return 0
	}

	return float64(t.timed) / t.dur.Seconds()
}

func validateCheck(conf CheckConfig) error {
	if conf.Leaves == 0 || bits.OnesCount32(conf.Leaves) != 1 {
		return errors.New("--pq-leaves must be a power of two", z.U64("leaves", uint64(conf.Leaves)))
	}

	if conf.Threshold < 0 || conf.Validators < 0 || conf.BatchesInFlight < 0 || conf.ComputeMsPerLeaf < 0 || conf.MaxHours < 0 {
		return errors.New("--pq-threshold, --pq-validators, --batches-in-flight, --compute-ms-per-leaf and --max-hours must not be negative")
	}

	if conf.TransferBytes < 2*8*checkFrameWords || conf.RelayTransferBytes < 2*8*checkFrameWords {
		return errors.New("--transfer-bytes and --relay-transfer-bytes must be at least 2 MiB")
	}

	if conf.RTTSamples <= 0 || conf.Timeout <= 0 {
		return errors.New("--rtt-samples and --timeout must be positive")
	}

	return nil
}

// RunCheck runs the pre-check of a PQ key ceremony with all other operators, who run it at the same time: it measures
// the connection type, RTT and throughput of each peer link, estimates the ceremony time, and writes a table to w. It
// returns an error on a no-go.
func RunCheck(ctx context.Context, conf CheckConfig, w io.Writer) (err error) {
	if err := validateCheck(conf); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(log.WithTopic(ctx, "pqtest"), conf.Timeout)
	defer cancel()

	dconf := Config{
		DefFile:             conf.DefFile,
		LockFile:            conf.LockFile,
		NoVerify:            conf.NoVerify,
		DataDir:             conf.DataDir,
		P2P:                 conf.P2P,
		ExecutionEngineAddr: conf.ExecutionEngineAddr,
		TestConfig:          conf.TestConfig,
	}

	def, err := loadDefinition(ctx, dconf)
	if err != nil {
		return err
	}

	n := len(def.Operators)

	t := def.Threshold
	if conf.Threshold != 0 {
		t = conf.Threshold
	}

	if err := checkShape(n, t); err != nil {
		return err
	}

	numVals := def.NumValidators
	if conf.Validators != 0 {
		numVals = conf.Validators
	}

	peers, err := def.Peers()
	if err != nil {
		return err
	}

	key, pID, self, unlock, err := loadKey(ctx, conf.DataDir, conf.TestConfig.P2PKey, def, "charon alpha pq test")
	if err != nil {
		return err
	}
	defer unlock()

	defHash := "0x" + hex.EncodeToString(def.DefinitionHash)

	report := CheckReport{
		DefinitionHash: defHash,
		OperatorIndex:  self,
		PeerName:       p2p.PeerName(pID),
		CharonVersion:  version.Version.String(),
		Threshold:      t,
		Operators:      n,
		Leaves:         conf.Leaves,
		Validators:     numVals,
		StartedAt:      time.Now().UTC(),
		Host:           newReportHost(),
		Peers:          []CheckPeer{},
		Problems:       []string{},
	}

	defer func() {
		if conf.ReportFile == "" {
			return
		}

		report.FinishedAt = time.Now().UTC()
		if err != nil {
			report.Error = err.Error()
		}

		if werr := writeReport(conf.ReportFile, report); werr != nil {
			log.Warn(ctx, "Failed to write PQ test report", werr)
		}
	}()

	network, err := eth2util.ForkVersionToNetwork(def.ForkVersion)
	if err != nil {
		network = "unknown"
	}

	stopMonitoring := startMonitoring(ctx, conf.MonitoringAddr, map[string]string{
		"cluster_hash":    defHash,
		"cluster_name":    def.Name,
		"cluster_network": network,
		"cluster_peer":    p2p.PeerName(pID),
	})
	defer stopMonitoring()

	p2pNode, shutdown, err := setupP2P(ctx, key, dconf, peers, def.DefinitionHash, def.UUID)
	if err != nil {
		return err
	}
	defer shutdown()

	peerIDs := make([]peer.ID, 0, len(peers))
	for _, p := range peers {
		peerIDs = append(peerIDs, p.ID)
	}

	recv := newCheckReceiver(p2pNode, self, peerIDs)
	defer p2pNode.RemoveStreamHandler(TestProtocolID)

	log.Info(ctx, "Waiting to connect to all peers...")

	session := newSession(string(TestProtocolID), def.DefinitionHash, [32]byte{})

	syncer, _, err := startSync(ctx, conf.Timeout, p2pNode, key, session, peerIDs, func(err error) {
		log.Warn(ctx, "Sync with peer failed", err)
	})
	if err != nil {
		return err
	}

	log.Info(ctx, "All peers connected, measuring links", z.Int("rtt_samples", conf.RTTSamples))

	// Links: try a direct connection to each peer, then sample the RTT.
	results := make([]CheckPeer, len(peers))

	var wg sync.WaitGroup

	for i, p := range peers {
		if i == self {
			continue
		}

		results[i] = CheckPeer{Index: i, PeerID: p.ID.String(), Name: p.Name, RTTMillis: []float64{}}

		wg.Go(func() {
			results[i].Connection, results[i].RemoteAddr = upgradeDirect(ctx, p2pNode, p.ID, conf.DirectTimeout)
			results[i].RTTMillis = sampleRTTs(ctx, p2pNode, p.ID, conf.RTTSamples)
		})
	}

	wg.Wait()

	// All links are measured: start the transfers in both directions on all links at once, as in a ceremony.
	if err := syncer.nextStep(ctx); err != nil {
		return errors.Wrap(err, "wait for peers to measure links")
	}

	log.Info(ctx, "Measuring throughput to all peers at once",
		z.Str("transfer", formatBytes(float64(conf.TransferBytes))),
		z.Str("relay_transfer", formatBytes(float64(conf.RelayTransferBytes))))

	uploads := make([]transfer, len(peers))

	for i, p := range peers {
		if i == self {
			continue
		}

		size := conf.TransferBytes
		if results[i].Connection != connDirect {
			size = conf.RelayTransferBytes
		}

		wg.Go(func() {
			uploads[i] = sendBulk(ctx, p2pNode, p.ID, size)
		})
	}

	wg.Wait()

	downloads, err := recv.await(ctx)
	if err != nil {
		return err
	}

	if err := syncer.shutdown(ctx, checkStepWait); err != nil {
		log.Warn(ctx, "Peers did not confirm the end of the PQ test", err)
	}

	var links []LinkMeasure

	for i := range peers {
		if i == self {
			continue
		}

		res := fillPeer(results[i], uploads[i], downloads[i])
		report.Peers = append(report.Peers, res)
		report.AggregateUploadBps += res.UploadBps

		if res.Error != "" {
			report.Problems = append(report.Problems, fmt.Sprintf("peer %s: %s", res.Name, res.Error))
			continue
		}

		links = append(links, LinkMeasure{UploadBps: res.UploadBps, DownloadBps: res.DownloadBps, RTTMedianSecs: res.RTTMedianMs / 1000})

		if res.Connection != connDirect {
			msg := fmt.Sprintf("peer %s is reachable only via a relay; relays limit circuit data far below a ceremony", res.Name)
			if conf.RequireDirect {
				report.Problems = append(report.Problems, msg)
			} else {
				log.Warn(ctx, "Relayed peer", nil, z.Str("peer", res.Name))
			}
		}
	}

	if len(links) == len(peers)-1 {
		est, err := estimate(EstimateParams{
			Operators:        n,
			Threshold:        t,
			Leaves:           conf.Leaves,
			Validators:       numVals,
			BytesPerLeaf:     conf.BytesPerLeaf,
			ComputeMsPerLeaf: conf.ComputeMsPerLeaf,
			BatchesInFlight:  conf.BatchesInFlight,
			MaxHours:         conf.MaxHours,
		}, links)
		if err != nil {
			report.Problems = append(report.Problems, err.Error())
		} else {
			report.Estimate = &est

			if !est.Go {
				report.Problems = append(report.Problems, fmt.Sprintf("estimated ceremony time %s exceeds --max-hours %g",
					formatDuration(est.TotalSecs), conf.MaxHours))
			}
		}
	}

	report.Go = len(report.Problems) == 0

	setCheckGauges(report)
	writeCheckTable(w, report)

	if !report.Go {
		return errors.New("PQ ceremony pre-check: no-go", z.Any("problems", report.Problems))
	}

	return nil
}

// upgradeDirect tries to reach a peer over a direct connection and returns the connection type and remote address.
func upgradeDirect(ctx context.Context, h host.Host, pID peer.ID, timeout time.Duration) (conn string, addr string) {
	deadline := time.Now().Add(timeout)

	for {
		conn, addr = linkType(h, pID)
		if conn == connDirect || time.Now().After(deadline) || ctx.Err() != nil {
			return conn, addr
		}

		_ = h.Connect(network.WithForceDirectDial(ctx, "pq_test"), peer.AddrInfo{ID: pID})

		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// sampleRTTs returns up to n libp2p ping round-trip times in milliseconds.
func sampleRTTs(ctx context.Context, h host.Host, pID peer.ID, n int) []float64 {
	ctx, cancel := context.WithTimeout(network.WithAllowLimitedConn(ctx, "pq_test"), time.Duration(n)*5*time.Second)
	defer cancel()

	resp := []float64{}

	for res := range ping.Ping(ctx, h, pID) {
		if res.Error != nil {
			break
		}

		resp = append(resp, float64(res.RTT.Microseconds())/1000)
		if len(resp) >= n {
			break
		}
	}

	return resp
}

// sendBulk sends size bytes of frames to the peer through a bounded queue, as the ceremony does, and returns the
// transfer as measured by the peer.
func sendBulk(ctx context.Context, h host.Host, pID peer.ID, size int64) transfer {
	s, err := h.NewStream(network.WithAllowLimitedConn(ctx, "pq_test"), pID, TestProtocolID)
	if err != nil {
		return transfer{err: errors.Wrap(err, "open stream")}
	}

	// The ceremony refuses a connection that is not hybrid post-quantum: so does its test.
	security := p2p.ConnSecurity(s.Conn())
	if err := p2p.RequireHybrid(h, s); err != nil {
		_ = s.Reset()

		hybridRefusedCounter.WithLabelValues(p2p.PeerName(pID)).Inc()

		return transfer{security: security, err: err}
	}

	o := newOutbox()

	go func() {
		words := make([]uint64, checkFrameWords)
		for i := range words {
			words[i] = uint64(i) * 0x9e3779b97f4a7c15
		}

		for seq, left := uint64(0), size; left > 0; seq++ {
			count := min(int64(len(words)), (left+7)/8)
			if !o.push(encodeFrame(0, seq, words[:count], false)) {
				return
			}

			left -= 8 * count
		}

		o.push(encodeFrame(0, 0, nil, true))
		o.close()
	}()

	stop := context.AfterFunc(ctx, o.fail)
	defer stop()

	if err := drain(o, bufio.NewWriterSize(s, 1<<16), func(int) {}); err != nil {
		o.fail()

		_ = s.Reset()

		return transfer{err: err}
	}

	if o.isFailed() {
		_ = s.Reset()
		return transfer{err: errors.Wrap(ctx.Err(), "transfer interrupted")}
	}

	if err := s.CloseWrite(); err != nil {
		_ = s.Reset()
		return transfer{err: errors.Wrap(err, "close stream")}
	}

	var res pb.TlxmssTestResult
	if err := pbio.NewDelimitedReader(s, 1024).ReadMsg(&res); err != nil {
		_ = s.Reset()
		return transfer{err: errors.Wrap(err, "read transfer result")}
	}

	_ = s.Close()

	return transfer{
		bytes:    res.GetBytes(),
		timed:    res.GetBytes() - min(res.GetBytes(), 8*checkFrameWords),
		dur:      time.Duration(res.GetDurationNanos()),
		security: security,
		hybrid:   true,
	}
}

// checkReceiver receives the bulk transfers of the peers and answers each with its measurement.
type checkReceiver struct {
	host  host.Host
	self  int
	peers []peer.ID

	mu   sync.Mutex
	got  []transfer
	done []bool
}

func newCheckReceiver(h host.Host, self int, peers []peer.ID) *checkReceiver {
	r := &checkReceiver{
		host:  h,
		self:  self,
		peers: peers,
		got:   make([]transfer, len(peers)),
		done:  make([]bool, len(peers)),
	}

	h.SetStreamHandler(TestProtocolID, r.handle)

	return r
}

func (r *checkReceiver) handle(s network.Stream) {
	idx := slices.Index(r.peers, s.Conn().RemotePeer())
	if idx < 0 || idx == r.self {
		_ = s.Reset()
		return
	}

	var res transfer
	security := p2p.ConnSecurity(s.Conn())
	if err := p2p.RequireHybrid(r.host, s); err != nil {
		hybridRefusedCounter.WithLabelValues(p2p.PeerName(r.peers[idx])).Inc()

		res = transfer{security: security, err: err}
	} else {
		res = r.receive(s)
		res.security, res.hybrid = security, true
	}

	r.mu.Lock()
	if !r.done[idx] {
		r.got[idx], r.done[idx] = res, true
	}
	r.mu.Unlock()

	if res.err != nil {
		_ = s.Reset()
		return
	}

	reply := &pb.TlxmssTestResult{
		Bytes:         res.bytes,
		DurationNanos: res.dur.Nanoseconds(),
	}

	if err := pbio.NewDelimitedWriter(s).WriteMsg(reply); err != nil {
		_ = s.Reset()
		return
	}

	_ = s.Close()
}

// receive reads the frames of a transfer and times them from the end of the first frame to the done frame.
func (*checkReceiver) receive(s network.Stream) transfer {
	rd := newFrameReader(s)

	var (
		first time.Time
		resp  transfer
	)

	for {
		f, _, err := readFrame(rd)
		if err != nil {
			resp.err = errors.Wrap(err, "read transfer")
			return resp
		}

		if f.done {
			break
		}

		resp.bytes += 8 * uint64(len(f.words))

		if first.IsZero() {
			first = time.Now()
		} else {
			resp.timed += 8 * uint64(len(f.words))
		}
	}

	if !first.IsZero() {
		resp.dur = time.Since(first)
	}

	return resp
}

// await waits until the transfers of all peers arrived.
func (r *checkReceiver) await(ctx context.Context) ([]transfer, error) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		r.mu.Lock()

		var missing []string

		for i, ok := range r.done {
			if i != r.self && !ok {
				missing = append(missing, p2p.PeerName(r.peers[i]))
			}
		}

		got := append([]transfer(nil), r.got...)
		r.mu.Unlock()

		if len(missing) == 0 {
			return got, nil
		}

		select {
		case <-ctx.Done():
			return nil, errors.New("timeout waiting for the transfers of peers", z.Any("missing", missing))
		case <-ticker.C:
		}
	}
}

// fillPeer adds the RTT statistics and transfer rates to the measurements of a peer.
func fillPeer(p CheckPeer, up, down transfer) CheckPeer {
	sorted := slices.Clone(p.RTTMillis)
	slices.Sort(sorted)

	p.RTTMinMs = quantile(sorted, 0)
	p.RTTMedianMs = quantile(sorted, 0.5)
	p.RTTP90Ms = quantile(sorted, 0.9)

	p.UploadBytes, p.UploadBps = up.bytes, up.rate()
	p.DownloadBytes, p.DownloadBps = down.bytes, down.rate()
	p.Security = up.security
	p.Hybrid = up.hybrid && down.hybrid

	switch {
	case !p.Hybrid:
		p.Error = fmt.Sprintf("connection is not hybrid post-quantum (upload %s, download %s); the ceremony would refuse it",
			orNone(up.security), orNone(down.security))
	case up.err != nil:
		p.Error = "upload: " + up.err.Error()
	case down.err != nil:
		p.Error = "download: " + down.err.Error()
	case len(sorted) == 0:
		p.Error = "no RTT samples"
	case p.UploadBps <= 0 || p.DownloadBps <= 0:
		p.Error = "no throughput measured"
	default:
	}

	return p
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}

	return s
}

func setCheckGauges(report CheckReport) {
	for _, p := range report.Peers {
		testRTTGauge.WithLabelValues(p.Name, "min").Set(p.RTTMinMs / 1000)
		testRTTGauge.WithLabelValues(p.Name, "median").Set(p.RTTMedianMs / 1000)
		testRTTGauge.WithLabelValues(p.Name, "p90").Set(p.RTTP90Ms / 1000)
		testUploadGauge.WithLabelValues(p.Name).Set(p.UploadBps)
		testDownloadGauge.WithLabelValues(p.Name).Set(p.DownloadBps)

		direct := 0.0
		if p.Connection == connDirect {
			direct = 1
		}

		testDirectGauge.WithLabelValues(p.Name).Set(direct)
	}

	if report.Estimate != nil {
		testEstimateGauge.Set(report.Estimate.TotalSecs)
	}

	goGauge := 0.0
	if report.Go {
		goGauge = 1
	}

	testGoGauge.Set(goGauge)
}

func writeCheckTable(w io.Writer, report CheckReport) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)

	_, _ = fmt.Fprint(tw, "PEER\tCONNECTION\tHYBRID PQ\tRTT MIN/MEDIAN/P90\tUPLOAD\tDOWNLOAD\tERROR\n")

	for _, p := range report.Peers {
		hybrid := "yes"
		if !p.Hybrid {
			hybrid = "NO (" + orNone(p.Security) + ")"
		}

		_, _ = fmt.Fprintf(tw, "%d %s\t%s\t%s\t%.1f/%.1f/%.1f ms\t%s/s\t%s/s\t%s\n", p.Index, p.Name, p.Connection, hybrid,
			p.RTTMinMs, p.RTTMedianMs, p.RTTP90Ms, formatBytes(p.UploadBps), formatBytes(p.DownloadBps), p.Error)
	}

	_ = tw.Flush()

	_, _ = fmt.Fprintf(w, "\nAggregate upload: %s/s\n", formatBytes(report.AggregateUploadBps))

	if e := report.Estimate; e != nil {
		_, _ = fmt.Fprintf(w, "Ceremony: %d-of-%d, %d leaves, %d validator(s), %s/leaf, %.2f ms/leaf compute, %d batches in flight\n",
			report.Threshold, report.Operators, report.Leaves, report.Validators, formatBytes(float64(e.BytesPerLeaf)),
			e.ComputeMsPerLeaf, e.BatchesInFlight)
		_, _ = fmt.Fprintf(w, "Per validator: upload %s (%s), latency %s, compute %s -> %s (%s-bound)\n",
			formatDuration(e.UploadSecs), formatBytes(float64(e.UploadBytes)), formatDuration(e.LatencySecs),
			formatDuration(e.ComputeSecs), formatDuration(e.PerValidatorSecs), e.Limit)
		_, _ = fmt.Fprintf(w, "Estimated ceremony time: %s\n", formatDuration(e.TotalSecs))
	}

	verdict := "GO"
	if !report.Go {
		verdict = "NO-GO"
	}

	_, _ = fmt.Fprintf(w, "Verdict: %s\n", verdict)

	for _, p := range report.Problems {
		_, _ = fmt.Fprintf(w, "  - %s\n", p)
	}
}

func formatBytes(b float64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB"}

	i := 0
	for b >= 1024 && i < len(units)-1 {
		b /= 1024
		i++
	}

	return fmt.Sprintf("%.1f %s", b, units[i])
}

func formatDuration(secs float64) string {
	return time.Duration(secs * float64(time.Second)).Round(time.Second).String()
}

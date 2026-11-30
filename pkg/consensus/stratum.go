package consensus

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Stratum v1 server for WINEX.
//
// Protocol: JSON-RPC lines over TCP (mining.subscribe / authorize / set_difficulty / notify / submit).
// WINEX proof-of-work is  H = SHA256( SHA256(index:prev:merkle:miner:ntime:nonce) || salt )  — NOT an 80-byte
// Bitcoin header — so stock SHA-256d ASICs / NiceHash rigs cannot mine it; WINEX-aware miners use this
// transport. mining.notify params (positional):
//   [job_id, prev_hash, block_index, merkle_root, ntime("%.4f"), block_target_hex, clean_jobs, miner_address, "winex-pow-v1"]
// mining.submit params: [worker, job_id, extranonce2(ignored), ntime, nonce(hex, up to 16 digits)]

type stratumJob struct {
	ID        string
	Index     int64
	Prev      string
	Merkle    string
	Timestamp float64
	NTime     string
	Target    string
}

type stratumConn struct {
	c        net.Conn
	enc      *json.Encoder
	mu       sync.Mutex
	miner    string
	authed   bool
	jobs     map[string]stratumJob
	lastJob  string
	accepted int
	rejected int
}

func (sc *stratumConn) send(v interface{}) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	_ = sc.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = sc.enc.Encode(v)
}

type stratumServer struct {
	eng       *NodeEngine
	shareBits int
	logf      func(string, ...interface{})
	mu        sync.Mutex
	conns     map[*stratumConn]bool
	seq       int64
}

// RunStratum listens on addr and serves miners until the listener fails.
func RunStratum(eng *NodeEngine, addr string, shareBits int, logf func(string, ...interface{})) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return ServeStratum(eng, ln, shareBits, logf)
}

// ServeStratum serves Stratum on an existing listener (used by tests).
func ServeStratum(eng *NodeEngine, ln net.Listener, shareBits int, logf func(string, ...interface{})) error {
	if shareBits < 1 || shareBits > 64 {
		shareBits = 24
	}
	s := &stratumServer{eng: eng, shareBits: shareBits, logf: logf, conns: map[*stratumConn]bool{}}
	logf("stratum listening on %s (share difficulty %d bits)", ln.Addr(), shareBits)
	go s.jobRefresher()
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func (s *stratumServer) shareTarget() *big.Int {
	t := new(big.Int).Lsh(big.NewInt(1), uint(256-s.shareBits))
	return t.Sub(t, big.NewInt(1))
}

func (s *stratumServer) newJob(sc *stratumConn) stratumJob {
	t := s.eng.GetMiningTemplate()
	ts := float64(time.Now().UnixNano()) / 1e9
	nt := fmt.Sprintf("%.4f", ts)
	ts, _ = strconv.ParseFloat(nt, 64)
	s.mu.Lock()
	s.seq++
	id := fmt.Sprintf("%x", s.seq)
	s.mu.Unlock()
	job := stratumJob{
		ID: id, Index: t["block_index"].(int64), Prev: t["prev_hash"].(string),
		Merkle: t["merkle_root"].(string), Timestamp: ts, NTime: nt, Target: t["target"].(string),
	}
	sc.mu.Lock()
	sc.jobs[id] = job
	sc.lastJob = id
	if len(sc.jobs) > 32 {
		for k := range sc.jobs {
			if k != id {
				delete(sc.jobs, k)
				break
			}
		}
	}
	sc.mu.Unlock()
	return job
}

func (s *stratumServer) notify(sc *stratumConn, clean bool) {
	j := s.newJob(sc)
	sc.send(map[string]interface{}{"id": nil, "method": "mining.notify",
		"params": []interface{}{j.ID, j.Prev, strconv.FormatInt(j.Index, 10), j.Merkle, j.NTime, j.Target, clean, sc.miner, "winex-pow-v1"}})
}

func (s *stratumServer) jobRefresher() {
	lastPrev := ""
	lastPush := time.Now()
	lastTarget := new(big.Int)
	for {
		time.Sleep(2 * time.Second)
		tip, _, _, _ := s.eng.ChainSnapshot()
		// v4.1: the required target eases with wall-clock time (180s decay, 360s floor). Push a new
		// job as soon as it is at least twice as easy, so miners switch to the lowered target at once.
		curTarget, _ := new(big.Int).SetString(s.eng.GetMiningTemplate()["target"].(string), 16)
		eased := curTarget != nil && lastTarget.Sign() > 0 && curTarget.Cmp(new(big.Int).Lsh(lastTarget, 1)) >= 0
		if tip != lastPrev || eased || time.Since(lastPush) > 45*time.Second {
			clean := tip != lastPrev || eased
			lastPrev, lastPush = tip, time.Now()
			if curTarget != nil {
				lastTarget = curTarget
			}
			s.mu.Lock()
			list := make([]*stratumConn, 0, len(s.conns))
			for c := range s.conns {
				list = append(list, c)
			}
			s.mu.Unlock()
			for _, c := range list {
				if c.authed {
					s.notify(c, clean)
				}
			}
		}
	}
}

func (s *stratumServer) handle(c net.Conn) {
	sc := &stratumConn{c: c, enc: json.NewEncoder(c), jobs: map[string]stratumJob{}}
	s.mu.Lock()
	s.conns[sc] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, sc)
		s.mu.Unlock()
		c.Close()
	}()
	r := bufio.NewReaderSize(c, 8192)
	for {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Minute))
		line, err := r.ReadBytes('\n')
		if err != nil {
			return
		}
		var req struct {
			ID     interface{}   `json:"id"`
			Method string        `json:"method"`
			Params []interface{} `json:"params"`
		}
		if json.Unmarshal(line, &req) != nil {
			sc.send(map[string]interface{}{"id": nil, "result": nil, "error": []interface{}{20, "malformed request", nil}})
			continue
		}
		reply := func(res interface{}) { sc.send(map[string]interface{}{"id": req.ID, "result": res, "error": nil}) }
		fail := func(code int, msg string) {
			sc.send(map[string]interface{}{"id": req.ID, "result": nil, "error": []interface{}{code, msg, nil}})
		}
		switch req.Method {
		case "mining.subscribe":
			reply([]interface{}{[]interface{}{[]string{"mining.set_difficulty", "1"}, []string{"mining.notify", "1"}}, "00000000", 4})
		case "mining.extranonce.subscribe":
			reply(true)
		case "mining.authorize":
			if len(req.Params) < 1 {
				fail(24, "unauthorized")
				continue
			}
			user := fmt.Sprintf("%v", req.Params[0])
			addr := strings.SplitN(user, ".", 2)[0]
			if !ValidateAddress(addr) {
				fail(24, "unauthorized: username must be a WNX address[.worker]")
				continue
			}
			sc.miner, sc.authed = addr, true
			reply(true)
			diff := float64(uint64(1) << uint(maxInt(s.shareBits-16, 0)))
			sc.send(map[string]interface{}{"id": nil, "method": "mining.set_difficulty", "params": []interface{}{diff}})
			s.notify(sc, true)
		case "mining.submit":
			if !sc.authed {
				fail(24, "unauthorized")
				continue
			}
			if len(req.Params) < 5 {
				fail(20, "invalid submit parameters")
				continue
			}
			jobID := fmt.Sprintf("%v", req.Params[1])
			sc.mu.Lock()
			job, ok := sc.jobs[jobID]
			sc.mu.Unlock()
			if !ok {
				sc.rejected++
				fail(21, "job not found (stale)")
				continue
			}
			nonceU, err := strconv.ParseUint(strings.TrimPrefix(fmt.Sprintf("%v", req.Params[4]), "0x"), 16, 63)
			if err != nil {
				fail(20, "invalid nonce")
				continue
			}
			nonce := int64(nonceU)
			hash := ComputePowHash(job.Index, job.Prev, job.Merkle, sc.miner, job.Timestamp, nonce)
			hInt, _ := new(big.Int).SetString(hash, 16)
			if hInt.Cmp(s.shareTarget()) > 0 {
				sc.rejected++
				fail(23, "low difficulty share")
				continue
			}
			sc.accepted++
			reply(true)
			if tgt, _ := new(big.Int).SetString(job.Target, 16); tgt != nil && hInt.Cmp(tgt) <= 0 {
				ok, msg := s.eng.SubmitBlock(sc.miner, job.Index, nonce, job.Timestamp, hash)
				s.logf("stratum block candidate #%d from %s: ok=%v %s", job.Index, sc.miner, ok, msg)
				if ok {
					s.notify(sc, true)
				}
			}
		default:
			fail(20, "unknown method")
		}
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

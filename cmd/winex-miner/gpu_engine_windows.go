//go:build windows

package main

import (
	"encoding/hex"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

var (
	openclDLL                 = syscall.NewLazyDLL("OpenCL.dll")
	procClGetPlatformIDs      = openclDLL.NewProc("clGetPlatformIDs")
	procClGetDeviceIDs        = openclDLL.NewProc("clGetDeviceIDs")
	procClGetDeviceInfo       = openclDLL.NewProc("clGetDeviceInfo")
	procClCreateContext       = openclDLL.NewProc("clCreateContext")
	procClCreateCommandQueue  = openclDLL.NewProc("clCreateCommandQueue")
	procClCreateProgramSource = openclDLL.NewProc("clCreateProgramWithSource")
	procClBuildProgram        = openclDLL.NewProc("clBuildProgram")
	procClCreateKernel        = openclDLL.NewProc("clCreateKernel")
	procClCreateBuffer        = openclDLL.NewProc("clCreateBuffer")
	procClSetKernelArg        = openclDLL.NewProc("clSetKernelArg")
	procClEnqueueNDRange      = openclDLL.NewProc("clEnqueueNDRangeKernel")
	procClEnqueueReadBuffer   = openclDLL.NewProc("clEnqueueReadBuffer")
	procClReleaseMemObject    = openclDLL.NewProc("clReleaseMemObject")
	procClFinish              = openclDLL.NewProc("clFinish")

	winCLOnce sync.Once
	winCLInit bool
	winCLName string
	winCLCtx  uintptr
	winCLQ    uintptr
	winCLKern uintptr
	winCLMu   sync.Mutex
)

const winOpenCLKernel = `
#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define S0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define S1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define s0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define s1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))

__constant uint K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

inline void sha256_block(uint *state, const uint *w_in) {
    uint w[64];
    for (int i = 0; i < 16; i++) w[i] = w_in[i];
    for (int i = 16; i < 64; i++) w[i] = s1(w[i-2]) + w[i-7] + s0(w[i-15]) + w[i-16];
    uint a=state[0], b=state[1], c=state[2], d=state[3];
    uint e=state[4], f=state[5], g=state[6], h=state[7];
    for (int i = 0; i < 64; i++) {
        uint t1 = h + S1(e) + CH(e, f, g) + K[i] + w[i];
        uint t2 = S0(a) + MAJ(a, b, c);
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    state[0]+=a; state[1]+=b; state[2]+=c; state[3]+=d;
    state[4]+=e; state[5]+=f; state[6]+=g; state[7]+=h;
}

__kernel void mine_winex(
    __global const uchar *prefix,
    const uint prefix_len,
    __global const uchar *salt,
    const uint salt_len,
    __global const uint *target_words,
    const ulong start_nonce,
    __global volatile uint *found_flag,
    __global ulong *found_nonce,
    __global uint *found_hash
) {
    if (*found_flag != 0) return;
    ulong gid = get_global_id(0);
    ulong nonce = start_nonce + gid;

    uchar buf[320];
    for (uint i = 0; i < prefix_len; i++) buf[i] = prefix[i];
    uint pos = prefix_len;

    uchar nbuf[24];
    int nlen = 0;
    ulong tmp = nonce;
    if (tmp == 0) {
        nbuf[nlen++] = '0';
    } else {
        while (tmp > 0) {
            nbuf[nlen++] = (uchar)('0' + (tmp % 10));
            tmp /= 10;
        }
    }
    for (int i = nlen - 1; i >= 0; i--) buf[pos++] = nbuf[i];
    for (uint i = 0; i < salt_len; i++) buf[pos++] = salt[i];

    uint state[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    uint bitlen = pos * 8;
    buf[pos++] = 0x80;
    while ((pos % 64) != 56) buf[pos++] = 0x00;
    buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
    buf[pos++] = (uchar)((bitlen >> 24) & 0xff);
    buf[pos++] = (uchar)((bitlen >> 16) & 0xff);
    buf[pos++] = (uchar)((bitlen >> 8) & 0xff);
    buf[pos++] = (uchar)(bitlen & 0xff);

    uint w[16];
    for (uint off = 0; off < pos; off += 64) {
        for (int i = 0; i < 16; i++) {
            w[i] = ((uint)buf[off + i*4] << 24) | ((uint)buf[off + i*4 + 1] << 16) |
                   ((uint)buf[off + i*4 + 2] << 8) | (uint)buf[off + i*4 + 3];
        }
        sha256_block(state, w);
    }

    uint w2[16];
    for (int i = 0; i < 8; i++) w2[i] = state[i];
    w2[8] = 0x80000000;
    for (int i = 9; i < 15; i++) w2[i] = 0;
    w2[15] = 256;
    uint state2[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    sha256_block(state2, w2);

    for (int i = 0; i < 8; i++) {
        if (state2[i] < target_words[i]) break;
        if (state2[i] > target_words[i]) return;
    }

    if (atomic_cmpxchg(found_flag, 0, 1) == 0) {
        *found_nonce = nonce;
        for (int i = 0; i < 8; i++) found_hash[i] = state2[i];
    }
}
`

func initWinOpenCL() {
	winCLOnce.Do(func() {
		if openclDLL.Load() != nil {
			return
		}
		var numPlat uint32
		r, _, _ := procClGetPlatformIDs.Call(0, 0, uintptr(unsafe.Pointer(&numPlat)))
		if int32(r) != 0 || numPlat == 0 {
			return
		}
		plats := make([]uintptr, numPlat)
		r, _, _ = procClGetPlatformIDs.Call(uintptr(numPlat), uintptr(unsafe.Pointer(&plats[0])), 0)
		if int32(r) != 0 {
			return
		}
		var dev uintptr
		for _, p := range plats {
			var numDev uint32
			r, _, _ = procClGetDeviceIDs.Call(p, 4 /* CL_DEVICE_TYPE_GPU */, 1, uintptr(unsafe.Pointer(&dev)), uintptr(unsafe.Pointer(&numDev)))
			if int32(r) == 0 && numDev > 0 {
				break
			}
			dev = 0
		}
		if dev == 0 {
			return
		}
		nameBuf := make([]byte, 256)
		var nameLen uintptr
		procClGetDeviceInfo.Call(dev, 0x102B /* CL_DEVICE_NAME */, uintptr(len(nameBuf)), uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(unsafe.Pointer(&nameLen)))
		if nameLen > 0 {
			winCLName = strings.TrimRight(string(nameBuf[:nameLen]), "\x00 ")
		} else {
			winCLName = "OpenCL GPU"
		}

		var errCode int32
		ctx, _, _ := procClCreateContext.Call(0, 1, uintptr(unsafe.Pointer(&dev)), 0, 0, uintptr(unsafe.Pointer(&errCode)))
		if errCode != 0 || ctx == 0 {
			return
		}
		q, _, _ := procClCreateCommandQueue.Call(ctx, dev, 0, uintptr(unsafe.Pointer(&errCode)))
		if errCode != 0 || q == 0 {
			return
		}
		srcBytes := append([]byte(winOpenCLKernel), 0)
		srcPtr := uintptr(unsafe.Pointer(&srcBytes[0]))
		srcLen := uintptr(len(winOpenCLKernel))
		prog, _, _ := procClCreateProgramSource.Call(ctx, 1, uintptr(unsafe.Pointer(&srcPtr)), uintptr(unsafe.Pointer(&srcLen)), uintptr(unsafe.Pointer(&errCode)))
		if errCode != 0 || prog == 0 {
			return
		}
		r, _, _ = procClBuildProgram.Call(prog, 1, uintptr(unsafe.Pointer(&dev)), 0, 0, 0)
		if int32(r) != 0 {
			return
		}
		kName := append([]byte("mine_winex"), 0)
		kern, _, _ := procClCreateKernel.Call(prog, uintptr(unsafe.Pointer(&kName[0])), uintptr(unsafe.Pointer(&errCode)))
		if errCode != 0 || kern == 0 {
			return
		}
		winCLCtx = ctx
		winCLQ = q
		winCLKern = kern
		winCLInit = true
	})
}

func IsNativeGPUAvailable() (bool, string) {
	initWinOpenCL()
	return winCLInit, winCLName
}

func RunGPUBatch(prefix, saltHex, targetHex string, startNonce uint64, batchSize uint32) (bool, uint64, string) {
	initWinOpenCL()
	if !winCLInit {
		return false, 0, ""
	}
	winCLMu.Lock()
	defer winCLMu.Unlock()

	pBytes := []byte(prefix)
	sBytes := []byte(saltHex)
	if len(pBytes) == 0 {
		pBytes = []byte{0}
	}
	if len(sBytes) == 0 {
		sBytes = []byte{0}
	}
	tBytes, err := hex.DecodeString(targetHex)
	if err != nil || len(tBytes) != 32 {
		return false, 0, ""
	}
	var tWords [8]uint32
	for i := 0; i < 8; i++ {
		tWords[i] = uint32(tBytes[i*4])<<24 | uint32(tBytes[i*4+1])<<16 | uint32(tBytes[i*4+2])<<8 | uint32(tBytes[i*4+3])
	}

	var errCode int32
	const clMemReadOnly = 1 << 2
	const clMemReadWrite = 1 << 0
	const clMemCopyHostPtr = 1 << 5

	bufPrefix, _, _ := procClCreateBuffer.Call(winCLCtx, clMemReadOnly|clMemCopyHostPtr, uintptr(len(pBytes)), uintptr(unsafe.Pointer(&pBytes[0])), uintptr(unsafe.Pointer(&errCode)))
	if errCode != 0 {
		return false, 0, ""
	}
	defer procClReleaseMemObject.Call(bufPrefix)

	bufSalt, _, _ := procClCreateBuffer.Call(winCLCtx, clMemReadOnly|clMemCopyHostPtr, uintptr(len(sBytes)), uintptr(unsafe.Pointer(&sBytes[0])), uintptr(unsafe.Pointer(&errCode)))
	if errCode != 0 {
		return false, 0, ""
	}
	defer procClReleaseMemObject.Call(bufSalt)

	bufTarget, _, _ := procClCreateBuffer.Call(winCLCtx, clMemReadOnly|clMemCopyHostPtr, 32, uintptr(unsafe.Pointer(&tWords[0])), uintptr(unsafe.Pointer(&errCode)))
	if errCode != 0 {
		return false, 0, ""
	}
	defer procClReleaseMemObject.Call(bufTarget)

	var zeroFlag uint32
	bufFlag, _, _ := procClCreateBuffer.Call(winCLCtx, clMemReadWrite|clMemCopyHostPtr, 4, uintptr(unsafe.Pointer(&zeroFlag)), uintptr(unsafe.Pointer(&errCode)))
	if errCode != 0 {
		return false, 0, ""
	}
	defer procClReleaseMemObject.Call(bufFlag)

	bufNonce, _, _ := procClCreateBuffer.Call(winCLCtx, clMemReadWrite, 8, 0, uintptr(unsafe.Pointer(&errCode)))
	if errCode != 0 {
		return false, 0, ""
	}
	defer procClReleaseMemObject.Call(bufNonce)

	bufHash, _, _ := procClCreateBuffer.Call(winCLCtx, clMemReadWrite, 32, 0, uintptr(unsafe.Pointer(&errCode)))
	if errCode != 0 {
		return false, 0, ""
	}
	defer procClReleaseMemObject.Call(bufHash)

	pLen := uint32(len(prefix))
	sLen := uint32(len(saltHex))
	procClSetKernelArg.Call(winCLKern, 0, unsafe.Sizeof(bufPrefix), uintptr(unsafe.Pointer(&bufPrefix)))
	procClSetKernelArg.Call(winCLKern, 1, 4, uintptr(unsafe.Pointer(&pLen)))
	procClSetKernelArg.Call(winCLKern, 2, unsafe.Sizeof(bufSalt), uintptr(unsafe.Pointer(&bufSalt)))
	procClSetKernelArg.Call(winCLKern, 3, 4, uintptr(unsafe.Pointer(&sLen)))
	procClSetKernelArg.Call(winCLKern, 4, unsafe.Sizeof(bufTarget), uintptr(unsafe.Pointer(&bufTarget)))
	procClSetKernelArg.Call(winCLKern, 5, 8, uintptr(unsafe.Pointer(&startNonce)))
	procClSetKernelArg.Call(winCLKern, 6, unsafe.Sizeof(bufFlag), uintptr(unsafe.Pointer(&bufFlag)))
	procClSetKernelArg.Call(winCLKern, 7, unsafe.Sizeof(bufNonce), uintptr(unsafe.Pointer(&bufNonce)))
	procClSetKernelArg.Call(winCLKern, 8, unsafe.Sizeof(bufHash), uintptr(unsafe.Pointer(&bufHash)))

	globalWork := uintptr(batchSize)
	r, _, _ := procClEnqueueNDRange.Call(winCLQ, winCLKern, 1, 0, uintptr(unsafe.Pointer(&globalWork)), 0, 0, 0, 0)
	if int32(r) != 0 {
		return false, 0, ""
	}
	procClFinish.Call(winCLQ)

	var flag uint32
	procClEnqueueReadBuffer.Call(winCLQ, bufFlag, 1, 0, 4, uintptr(unsafe.Pointer(&flag)), 0, 0, 0)
	if flag != 0 {
		var winNonce uint64
		var winHash [8]uint32
		procClEnqueueReadBuffer.Call(winCLQ, bufNonce, 1, 0, 8, uintptr(unsafe.Pointer(&winNonce)), 0, 0, 0)
		procClEnqueueReadBuffer.Call(winCLQ, bufHash, 1, 0, 32, uintptr(unsafe.Pointer(&winHash[0])), 0, 0, 0)
		out := make([]byte, 32)
		for i := 0; i < 8; i++ {
			out[i*4] = byte(winHash[i] >> 24)
			out[i*4+1] = byte(winHash[i] >> 16)
			out[i*4+2] = byte(winHash[i] >> 8)
			out[i*4+3] = byte(winHash[i])
		}
		return true, winNonce, hex.EncodeToString(out)
	}
	return false, 0, ""
}

// Package protocol contains the JSON control protocol, authentication
// helpers and key derivation shared by the server and both clients.
package protocol

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Role identifies one of the two permitted clients.
type Role string

const (
	RoleWindows Role = "windows"
	RoleUbuntu  Role = "ubuntu"
)

func (r Role) Valid() bool { return r == RoleWindows || r == RoleUbuntu }

func (r Role) Other() Role {
	if r == RoleWindows {
		return RoleUbuntu
	}
	return RoleWindows
}

// Direction describes the file transfer direction.
const (
	DirectionWinToUbuntu = "windows-to-ubuntu"
	DirectionUbuntuToWin = "ubuntu-to-windows"
)

const (
	ChunkSize       int64 = 10 << 20 // 10 MiB logical chunks
	MaxListingItems       = 5000
	ProtocolVersion       = 1

	// DefaultChunkDelayMS is the initial per-chunk sender pause on a new
	// client. MaxChunkDelayMS bounds both local input and values received from
	// a peer.
	DefaultChunkDelayMS = 100
	MaxChunkDelayMS     = 60000
)

// ValidateChunkDelayMS checks the configured sender pause after each
// acknowledged 10 MiB chunk.
func ValidateChunkDelayMS(ms int) error {
	if ms < 0 || ms > MaxChunkDelayMS {
		return fmt.Errorf("chunk delay must be between 0 and %d ms", MaxChunkDelayMS)
	}
	return nil
}

// ResolveChunkDelayMS reads the optional per-job value from a request. A
// missing field comes from an older client and keeps its old no-delay
// behavior; an explicit zero means the same thing. New Windows clients always
// send their configured value.
func ResolveChunkDelayMS(ms *int) (int, error) {
	if ms == nil {
		return 0, nil
	}
	if err := ValidateChunkDelayMS(*ms); err != nil {
		return 0, err
	}
	return *ms, nil
}

// Control message types.
const (
	TypeHello = "hello"
	// ListDirReq / ListDirResp implement remote directory browsing.
	TypeListDirReq  = "list_dir_req"
	TypeListDirResp = "list_dir_resp"
	// Job negotiation.
	TypeJobRequest = "job_request"
	TypeJobOffer   = "job_offer"
	TypeJobAccept  = "job_accept"
	TypeJobReject  = "job_reject"
	TypeJobCancel  = "job_cancel"
	TypeJobEnd     = "job_end"
	// UDP rendezvous and fallback.
	TypeP2PPrepare  = "p2p_prepare"
	TypeP2PInfo     = "p2p_info"
	TypeP2PReady    = "p2p_ready"
	TypeP2PGo       = "p2p_go"
	TypeRelaySwitch = "relay_switch"
	// Server-to-client status notifications.
	TypePeerStatus       = "peer_status"
	TypePeerOffline      = "peer_offline"
	TypeServerCertUpdate = "server_cert_update"
)

// Envelope is the unit forwarded by the public server. Data is kept as raw
// JSON so the server never needs to know the payload layout.
type Envelope struct {
	Type  string          `json:"type"`
	ID    string          `json:"id,omitempty"`
	JobID string          `json:"job_id,omitempty"`
	From  string          `json:"from,omitempty"`
	To    string          `json:"to,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// NewEnvelope marshals payload into Data.
func NewEnvelope(typ, id, jobID, to string, payload any) (Envelope, error) {
	e := Envelope{Type: typ, ID: id, JobID: jobID, To: to}
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return Envelope{}, err
		}
		e.Data = b
	}
	return e, nil
}

// FileMeta describes a selected file. Path is only used locally by the source
// side and is never part of the wire descriptor.
type FileMeta struct {
	FileID string `json:"file_id"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"` // UnixNano
}

// ListDirReqData is sent by the Windows side to the Ubuntu side.
type ListDirReqData struct {
	Path string `json:"path"`
}

// Entry is one directory entry returned while browsing.
type Entry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	MTime   int64  `json:"mtime"`
	Regular bool   `json:"regular"`
}

// Listing is a directory snapshot.
type Listing struct {
	Path      string  `json:"path"`
	Parent    string  `json:"parent,omitempty"`
	Home      string  `json:"home"`
	Entries   []Entry `json:"entries"`
	Truncated bool    `json:"truncated"`
}

type ListDirRespData struct {
	Listing *Listing `json:"listing,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// JobRequest is Windows' opening message for every transfer job.
// For windows-to-ubuntu it carries the resolved file descriptor and the
// Windows X25519 public key. For ubuntu-to-windows it carries source paths
// and the Windows public key; Ubuntu resolves and returns a JobOffer.
type JobRequestData struct {
	Direction string     `json:"direction"`
	Files     []FileMeta `json:"files,omitempty"`
	Paths     []string   `json:"paths,omitempty"`
	PubKey    string     `json:"pub_key"`
	// ChunkDelayMS is the sender pause after each acknowledged chunk for this
	// attempt. It is optional on the wire so older clients remain compatible;
	// a missing value keeps the old no-delay behavior.
	ChunkDelayMS *int `json:"chunk_delay_ms,omitempty"`
	// UseRelay asks both sides to skip P2P for this attempt and use the public
	// relay. The initiating Windows client decides this per attempt.
	UseRelay bool `json:"use_relay,omitempty"`
}

type JobOfferData struct {
	Direction string     `json:"direction"`
	Files     []FileMeta `json:"files"`
	PubKey    string     `json:"pub_key"`
}

type JobAcceptData struct {
	PubKey string `json:"pub_key,omitempty"`
	Error  string `json:"error,omitempty"`
}

type JobRejectData struct {
	Error string `json:"error"`
	// RetryClass tells the initiator whether an automatic retry can help.
	RetryClass string `json:"retry_class,omitempty"`
}

type JobEndData struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	// RetryClass classifies transient failures so the Windows retry loop can
	// distinguish a broken link from a permanent local/peer error.
	RetryClass string `json:"retry_class,omitempty"`
}

// Retry classes carried in job_end/job_reject. An empty class is permanent.
const (
	RetryClassP2P      = "p2p"
	RetryClassNetwork  = "network"
	RetryClassPeerBusy = "peer_busy"
)

type P2PPrepareData struct {
	Candidates []string `json:"candidates"`
}

type P2PInfoData struct {
	SessionID  string   `json:"session_id"`
	Candidates []string `json:"candidates"`
}

type PeerStatusData struct {
	Role   string `json:"role"`
	Online bool   `json:"online"`
}

// ServerCertUpdateData is a notification pushed after the server reloads its
// TLS certificate. It carries only public certificate material; clients verify
// it against their existing trust roots and do not replace their trust anchor.
type ServerCertUpdateData struct {
	CertPEM  string `json:"cert_pem"`
	NotAfter int64  `json:"not_after"`
}

// ---- Authentication wire messages ----

type AuthChallenge struct {
	Type        string `json:"type"`
	ServerNonce string `json:"server_nonce"`
}

type AuthResponse struct {
	Type         string `json:"type"`
	Role         string `json:"role"`
	ClientNonce  string `json:"client_nonce"`
	Proof        string `json:"proof"`
	SessionToken string `json:"session_token,omitempty"` // required for relay auth
}

type AuthOK struct {
	Type        string `json:"type"`
	ServerProof string `json:"server_proof"`
	Role        string `json:"role"`
	PeerOnline  bool   `json:"peer_online"`
	UDPAddr     string `json:"udp_addr,omitempty"`
	UDPPort     int    `json:"udp_port,omitempty"`
	UDPCookie   string `json:"udp_cookie,omitempty"`
	RelayToken  string `json:"relay_token,omitempty"`
}

type AuthError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	Code    int    `json:"code,omitempty"`
}

// Auth message type constants.
const (
	TypeAuthChallenge = "auth_challenge"
	TypeAuthResponse  = "auth_response"
	TypeAuthOK        = "auth_ok"
	TypeAuthError     = "auth_error"
)

// AuthProof computes the challenge-response proof for one side of the
// handshake. The password itself never leaves the configuration.
func AuthProof(password string, role Role, serverNonce, clientNonce []byte, side string) string {
	return AuthProofHex(password, role, base64.StdEncoding.EncodeToString(serverNonce), base64.StdEncoding.EncodeToString(clientNonce), side)
}

func AuthProofHex(password string, role Role, serverNonce, clientNonce, side string) string {
	input := fmt.Sprintf("p2p-auth-v1|%s|%s|%s|%s", side, role, serverNonce, clientNonce)
	return base64.StdEncoding.EncodeToString(hmacSHA256([]byte(password), []byte(input)))
}

// Nonce returns n cryptographically random bytes.
func Nonce(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// RandomToken returns a URL-safe random string.
func RandomToken(nBytes int) (string, error) {
	b, err := Nonce(nBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseRole validates a wire role string.
func ParseRole(s string) (Role, error) {
	r := Role(strings.ToLower(strings.TrimSpace(s)))
	if !r.Valid() {
		return "", errors.New("invalid role")
	}
	return r, nil
}

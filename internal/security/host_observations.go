package security

import (
    "context"
    "encoding/json"
    "errors"
    "log/slog"
    "net"
    "net/netip"
    "path/filepath"
    "time"

    "github.com/wongyiuming/FrontierCloud-Gin/internal/store"
)

// RunHostObservations connects only to the monitor's read-only volume. A
// disconnected producer is retried, but individual packets are never replayed.
func (s *Service) RunHostObservations(ctx context.Context, nodeID string) {
    if s.selfStatusPath=="" {return}
    path:=filepath.Join(filepath.Dir(s.selfStatusPath),"events.sock")
    dialer:=net.Dialer{}
    down:=false
    for ctx.Err()==nil {
        conn,err:=dialer.DialContext(ctx,"unixpacket",path)
        if err==nil {
            if down {slog.Info("Host observation monitor reconnected");down=false}
            stop:=context.AfterFunc(ctx,func(){conn.Close()})
            err=s.receiveHostObservations(ctx,conn,nodeID)
            stop()
            conn.Close()
        }
        if ctx.Err()!=nil{return}
        if err!=nil && !down {slog.Warn("Host observation receiver disconnected");down=true}
        select {case <-ctx.Done():return;case <-time.After(time.Second):}
    }
}

func (s *Service) receiveHostObservations(ctx context.Context, conn net.Conn,nodeID string) error {
    var packet [513]byte
    for {
        n,err:=conn.Read(packet[:])
        if err!=nil{return err}
        var event struct{
            Source netip.Addr
            Protocol string
            Port uint16
        }
        if n>512 || json.Unmarshal(packet[:n],&event)!=nil || !event.Source.Unmap().IsGlobalUnicast() || event.Source.Zone()!="" || event.Port==0 {
            return errors.New("invalid host observation")
        }
        write,cancel:=context.WithTimeout(ctx,2*time.Second)
        switch event.Protocol {
        case "tcp":
            _,err=s.InvalidPort(write,event.Source.Unmap().String(),event.Port,store.AdminAudit{SourceSummary:"host-monitor"})
        case "udp":
            err=s.RecordUDPObservation(write,event.Source,event.Port,nodeID)
        default:
            err=errors.New("unknown host observation protocol")
        }
        cancel()
        if err!=nil{return err}
    }
}

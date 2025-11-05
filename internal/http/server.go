// WNC: HTTP Server for UPF IPv6 Router Advertisement Injection (Created by WNC)
//
// This package implements a RESTful HTTP service that allows external Network Functions
// (primarily SMF) to trigger Router Advertisement injection for IPv6 UE sessions.
//
// Purpose:
// - Provides HTTP API endpoint for RA injection control from SMF
// - Bridges PFCP session management with gtp5g kernel module RA injection
// - Enables stateless RA delivery mechanism for IPv6 PDU sessions
//
// Architecture:
// - Gin-based HTTP server with graceful shutdown support
// - Configurable listen address and port (IPv4/IPv6 dual-stack)
// - Health check endpoint for service monitoring
// - Integration with UPF forwarder driver for RA injection
//
// API Endpoints:
// - POST /upf/v1/inject-ra - Router Advertisement injection (see handler_ra.go)
// - GET  /health           - Service health check
//
// Configuration:
// - Enabled via config.yaml HttpService.Enable flag
// - Listen address defaults to PFCP address if not specified
// - Default port: 8080 (configurable via factory.UpfHttpDefaultPort)
//
// Related files:
// - handler_ra.go: RA injection request handler implementation
// - internal/forwarder/gtp5g.go: gtp5g driver RA injection logic
// - pkg/factory/config.go: HTTP service configuration structure
package http

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/internal/logger"
	"github.com/free5gc/go-upf/pkg/factory"
)

// WNC: HTTP server for Router Advertisement injection (Phase 3.2.4)
// Provides REST API endpoint for SMF to trigger RA delivery to UEs

type Server struct {
	cfg      *factory.Config
	driver   forwarder.Driver
	server   *http.Server
	log      *logrus.Entry
	ctx      context.Context
	cancel   context.CancelFunc
}

func NewServer(cfg *factory.Config, driver forwarder.Driver) *Server {
	ctx, cancel := context.WithCancel(context.Background())

	s := &Server{
		cfg:    cfg,
		driver: driver,
		log:    logger.MainLog.WithField("component", "HttpServer"),
		ctx:    ctx,
		cancel: cancel,
	}

	return s
}

func (s *Server) Start(wg *sync.WaitGroup) error {
	if s.cfg.HttpService == nil || !s.cfg.HttpService.Enable {
		s.log.Infof("WNC: HTTP service disabled, skipping HTTP server start")
		return nil
	}

	// Set Gin to release mode to reduce log verbosity
	gin.SetMode(gin.ReleaseMode)

	router := gin.New()
	router.Use(gin.Recovery())

	// WNC: Router Advertisement injection endpoint
	v1 := router.Group("/upf/v1")
	{
		v1.POST("/inject-ra", s.HandleInjectRA)
	}

	// Health check endpoint
	router.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status": "healthy",
			"service": "upf-http",
		})
	})

	addr := s.getListenAddr()
	s.server = &http.Server{
		Addr:    addr,
		Handler: router,
	}

	s.log.Infof("WNC: Starting HTTP server on %s", addr)

	wg.Add(1)
	go func() {
		defer wg.Done()

		if err := s.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			s.log.Errorf("WNC: HTTP server error: %v", err)
		}
	}()

	s.log.Infof("WNC: HTTP RA injection endpoint started on %s", addr)
	return nil
}

func (s *Server) Stop() {
	if s.server == nil {
		return
	}

	s.log.Infof("WNC: Stopping HTTP server...")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := s.server.Shutdown(ctx); err != nil {
		s.log.Errorf("WNC: HTTP server shutdown error: %v", err)
	}

	s.cancel()
	s.log.Infof("WNC: HTTP server stopped")
}

func (s *Server) getListenAddr() string {
	addr := s.cfg.HttpService.Addr
	if addr == "" {
		addr = s.cfg.Pfcp.Addr // Default to PFCP address
		if addr == "" {
			addr = factory.UpfDefaultIPv4
		}
	}

	port := s.cfg.HttpService.Port
	if port == 0 {
		port = factory.UpfHttpDefaultPort
	}

	// WNC: Use net.JoinHostPort for proper IPv6 literal handling (adds brackets)
	return net.JoinHostPort(addr, strconv.Itoa(int(port)))
}

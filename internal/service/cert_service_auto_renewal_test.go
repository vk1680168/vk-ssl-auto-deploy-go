package service

import (
	"errors"
	"reflect"
	"testing"

	"vk-ssl-auto-deploy-go/internal/client"
)

type autoRenewalAPIClientMock struct {
	allResponses  map[int]*client.CertListResponse
	allErr        error
	allCalls      []int
	filteredCalls int
}

func (m *autoRenewalAPIClientMock) GetCertList(pageIndex, pageSize int) (*client.CertListResponse, error) {
	m.filteredCalls++
	return nil, errors.New("filtered GetCertList should not be called")
}

func (m *autoRenewalAPIClientMock) GetAllCertList(pageIndex, pageSize int) (*client.CertListResponse, error) {
	m.allCalls = append(m.allCalls, pageIndex)
	if m.allErr != nil {
		return nil, m.allErr
	}
	return m.allResponses[pageIndex], nil
}

func (m *autoRenewalAPIClientMock) DownloadCerts(certIDs []string) (*client.CertDownloadResponse, error) {
	return nil, errors.New("DownloadCerts should not be called")
}

func certListResponse(total int, rows ...client.CertItem) *client.CertListResponse {
	resp := &client.CertListResponse{Code: 0, Msg: "success"}
	resp.Data.Total = total
	resp.Data.Rows = rows
	return resp
}

func TestGetAutoRenewalExpireTimesPaginatesAndSelectsLatestCert(t *testing.T) {
	mock := &autoRenewalAPIClientMock{allResponses: map[int]*client.CertListResponse{
		1: certListResponse(3,
			client.CertItem{ID: "old", Domains: []string{"example.com"}, ExpireTime: 100, AutoRenewalExpireTime: 10},
			client.CertItem{ID: "other", Domains: []string{"other.com"}, ExpireTime: 300, AutoRenewalExpireTime: 30},
		),
		2: certListResponse(3,
			client.CertItem{ID: "new", Domains: []string{"example.com"}, ExpireTime: 200, AutoRenewalExpireTime: 20},
		),
	}}
	service := &CertService{apiClient: mock}

	got, err := service.GetAutoRenewalExpireTimes()
	if err != nil {
		t.Fatalf("GetAutoRenewalExpireTimes() error = %v", err)
	}
	want := map[string]int64{"example.com": 20, "other.com": 30}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expire times = %#v, want %#v", got, want)
	}
	if !reflect.DeepEqual(mock.allCalls, []int{1, 2}) {
		t.Errorf("unfiltered page calls = %v, want [1 2]", mock.allCalls)
	}
	if mock.filteredCalls != 0 {
		t.Errorf("filtered GetCertList called %d times", mock.filteredCalls)
	}
}

func TestGetAutoRenewalExpireTimesReturnsRemoteError(t *testing.T) {
	wantErr := errors.New("remote unavailable")
	mock := &autoRenewalAPIClientMock{allErr: wantErr}
	service := &CertService{apiClient: mock}

	if _, err := service.GetAutoRenewalExpireTimes(); !errors.Is(err, wantErr) {
		t.Fatalf("GetAutoRenewalExpireTimes() error = %v, want %v", err, wantErr)
	}
}

package plugins

import (
	"fmt"
	"net"
	"net/http"
	"regexp"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/go-resty/resty/v2"
	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/assert"
)

func TestBuildSendEventFailValidation(t *testing.T) {
	edgeviewCloud := InitEdgeviewCloud("", "", false)

	_, err := edgeviewCloud.SendEvent(tracer.Event{})

	assert.Equal(t, "authToken is empty", err.Error())
}

func TestBuildSendEventWithResults(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081"

	// Given
	httpmock.RegisterResponder("POST", fmt.Sprintf("%s/events", uri),
		func(req *http.Request) (*http.Response, error) {
			resp, err := httpmock.NewJsonResponse(200, &tracer.Event{})
			if err != nil {
				return httpmock.NewStringResponse(500, ""), nil
			}
			return resp, nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client

	//When
	result, err := edgeviewCloud.SendEvent(tracer.Event{})

	//Then
	assert.Equal(t, true, result)
	assert.Nil(t, err)
}

func TestBuildSendEventErro(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081/events"

	// Given
	httpmock.RegisterResponder("POST", uri,
		func(req *http.Request) (*http.Response, error) {
			return httpmock.NewStringResponse(500, ""), nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client

	//When
	result, _ := edgeviewCloud.SendEvent(tracer.Event{})

	//Then
	assert.Equal(t, false, result)
}

func TestGetHoneypotsConfigurationsWithResults(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081"

	// Given
	httpmock.RegisterResponder("GET", fmt.Sprintf("%s/honeypots", uri),
		func(req *http.Request) (*http.Response, error) {
			resp, err := httpmock.NewJsonResponse(200, &[]HoneypotConfigResponseDTO{
				{
					ID:      "123456",
					Config:  "apiVersion: \"v1\"\nprotocol: \"ssh\"\naddress: \":2222\"\ndescription: \"SSH interactive ChatGPT\"\ncommands:\n  - regex: \"^(.+)$\"\n    plugin: \"LLMService\"\nserverVersion: \"OpenSSH\"\nserverName: \"ubuntu\"\npasswordRegex: \"^(root|qwerty|Smoker666|123456|jenkins|minecraft|sinus|alex|postgres|Ly123456)$\"\ndeadlineTimeoutSeconds: 60\nplugin:\n  llmModel: \"gpt-4o\"\n  openAISecretKey: \"1234\"\n",
					TokenID: "1234567",
				},
			})
			if err != nil {
				return httpmock.NewStringResponse(500, ""), nil
			}
			return resp, nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client

	//When
	result, configurationsHash, err := edgeviewCloud.GetHoneypotsConfigurations()

	//Then
	assert.Equal(t, &[]parser.EdgeviewServiceConfiguration{
		{
			ApiVersion:  "v1",
			Protocol:    "ssh",
			Address:     ":2222",
			Description: "SSH interactive ChatGPT",
			Commands: []parser.Command{
				{
					RegexStr: "^(.+)$",
					Regex:    regexp.MustCompile("^(.+)$"),
					Plugin:   "LLMService",
				},
			},
			ServerVersion:          "OpenSSH",
			ServerName:             "ubuntu",
			PasswordRegex:          "^(root|qwerty|Smoker666|123456|jenkins|minecraft|sinus|alex|postgres|Ly123456)$",
			DeadlineTimeoutSeconds: 60,
			Plugin: parser.Plugin{
				LLMModel:        "gpt-4o",
				OpenAISecretKey: "1234",
			},
			TrustedProxiesNets: []*net.IPNet{},
		},
	}, &result)
	assert.Equal(t, "f2c2caa83099d5bdda0b29fe2823d76f3242b9897a379d39a0ccb8b9320143a5", configurationsHash)
	assert.Nil(t, err)
}

func TestGetHoneypotsConfigurationsWithErrorValidation(t *testing.T) {
	//Given
	edgeviewCloud := InitEdgeviewCloud("", "", false)

	//When
	result, _, err := edgeviewCloud.GetHoneypotsConfigurations()

	//Then
	assert.Nil(t, result)
	assert.Equal(t, "authToken is empty", err.Error())
}

func TestGetHoneypotsConfigurationsWithErrorAPI(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081"

	// Given
	httpmock.RegisterResponder("GET", fmt.Sprintf("%s/honeypots", uri),
		func(req *http.Request) (*http.Response, error) {
			return httpmock.NewStringResponse(500, ""), nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client

	//When
	result, _, err := edgeviewCloud.GetHoneypotsConfigurations()

	//Then
	assert.Nil(t, result)
	assert.Equal(t, "Response code: 500, error: ", err.Error())
}

func TestGetHoneypotsConfigurationsWithErrorUnmarshal(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081"

	// Given
	httpmock.RegisterResponder("GET", fmt.Sprintf("%s/honeypots", uri),
		func(req *http.Request) (*http.Response, error) {
			resp, err := httpmock.NewJsonResponse(200, "error")
			if err != nil {
				return httpmock.NewStringResponse(500, ""), nil
			}
			return resp, nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client

	//When
	result, _, err := edgeviewCloud.GetHoneypotsConfigurations()

	//Then
	assert.Nil(t, result)
	assert.Equal(t, "json: cannot unmarshal string into Go value of type []plugins.HoneypotConfigResponseDTO", err.Error())
}

func TestGetHoneypotsConfigurationsWithErrorDeserializeYaml(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081"

	// Given
	httpmock.RegisterResponder("GET", fmt.Sprintf("%s/honeypots", uri),
		func(req *http.Request) (*http.Response, error) {
			resp, err := httpmock.NewJsonResponse(200, &[]HoneypotConfigResponseDTO{
				{
					ID:      "123456",
					Config:  "error",
					TokenID: "1234567",
				},
			})
			if err != nil {
				return httpmock.NewStringResponse(500, ""), nil
			}
			return resp, nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client

	//When
	result, _, err := edgeviewCloud.GetHoneypotsConfigurations()

	//Then
	assert.Nil(t, result)
	assert.Equal(t, "yaml: unmarshal errors:\n  line 1: cannot unmarshal !!str `error` into parser.EdgeviewServiceConfiguration", err.Error())
}

func TestCheckConfigurationsChanged_FirstCall(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081"
	config := "apiVersion: \"v1\"\nprotocol: \"ssh\"\naddress: \":2222\"\ndeadlineTimeoutSeconds: 60\npasswordRegex: \"^root$\"\n"

	httpmock.RegisterResponder("GET", fmt.Sprintf("%s/honeypots", uri),
		func(req *http.Request) (*http.Response, error) {
			resp, err := httpmock.NewJsonResponse(200, &[]HoneypotConfigResponseDTO{
				{ID: "123456", Config: config, TokenID: "1234567"},
			})
			if err != nil {
				return httpmock.NewStringResponse(500, ""), nil
			}
			return resp, nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client

	newHash, changed, err := edgeviewCloud.checkConfigurationsChanged("")
	assert.Nil(t, err)
	assert.False(t, changed)
	assert.NotEmpty(t, newHash)
}

func TestCheckConfigurationsChanged_ConfigsChanged(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081"
	callCount := 0

	httpmock.RegisterResponder("GET", fmt.Sprintf("%s/honeypots", uri),
		func(req *http.Request) (*http.Response, error) {
			callCount++
			config := "apiVersion: \"v1\"\nprotocol: \"ssh\"\naddress: \":2222\"\ndeadlineTimeoutSeconds: 60\npasswordRegex: \"^root$\"\n"
			if callCount > 1 {
				config = "apiVersion: \"v1\"\nprotocol: \"ssh\"\naddress: \":2223\"\ndeadlineTimeoutSeconds: 60\npasswordRegex: \"^root$\"\n"
			}
			resp, err := httpmock.NewJsonResponse(200, &[]HoneypotConfigResponseDTO{
				{ID: "123456", Config: config, TokenID: "1234567"},
			})
			if err != nil {
				return httpmock.NewStringResponse(500, ""), nil
			}
			return resp, nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client

	firstHash, changed, err := edgeviewCloud.checkConfigurationsChanged("")
	assert.Nil(t, err)
	assert.False(t, changed)
	assert.NotEmpty(t, firstHash)

	secondHash, changed, err := edgeviewCloud.checkConfigurationsChanged(firstHash)
	assert.Nil(t, err)
	assert.True(t, changed)
	assert.NotEqual(t, firstHash, secondHash)
}

func TestCheckConfigurationsChanged_HTTPError(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081"

	httpmock.RegisterResponder("GET", fmt.Sprintf("%s/honeypots", uri),
		func(req *http.Request) (*http.Response, error) {
			return httpmock.NewStringResponse(500, ""), nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client

	newHash, changed, err := edgeviewCloud.checkConfigurationsChanged("")
	assert.NotNil(t, err)
	assert.Empty(t, newHash)
	assert.False(t, changed)
}

func TestVerifyConfigurationsChanged_StopsOnDone(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())

	uri := "localhost:8081"
	callCount := 0

	httpmock.RegisterResponder("GET", fmt.Sprintf("%s/honeypots", uri),
		func(req *http.Request) (*http.Response, error) {
			callCount++
			config := "apiVersion: \"v1\"\nprotocol: \"ssh\"\naddress: \":2222\"\n"
			if callCount > 1 {
				config = "apiVersion: \"v1\"\nprotocol: \"ssh\"\naddress: \":2223\"\n"
			}
			resp, err := httpmock.NewJsonResponse(200, &[]HoneypotConfigResponseDTO{
				{ID: "123456", Config: config, TokenID: "1234567"},
			})
			if err != nil {
				return httpmock.NewStringResponse(500, ""), nil
			}
			return resp, nil
		},
	)

	exitCalled := make(chan struct{}, 1)
	origExit := exitFunction
	defer func() { exitFunction = origExit }()
	exitFunction = func(c int) {
		exitCalled <- struct{}{}
	}

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client
	edgeviewCloud.PollingInterval = 50 * time.Millisecond

	done := make(chan error, 1)
	go func() {
		done <- edgeviewCloud.verifyConfigurationsChanged()
	}()

	select {
	case <-exitCalled:
		assert.Greater(t, callCount, 1)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for exitFunction")
	}

	exitFunction = func(c int) {}
	edgeviewCloud.Stop()
	httpmock.DeactivateAndReset()

	select {
	case err := <-done:
		assert.Nil(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for goroutine to stop")
	}
}

func TestVerifyConfigurationsChanged_ReturnsHTTPError(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081"

	httpmock.RegisterResponder("GET", fmt.Sprintf("%s/honeypots", uri),
		func(req *http.Request) (*http.Response, error) {
			return httpmock.NewStringResponse(500, ""), nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client
	edgeviewCloud.PollingInterval = 50 * time.Millisecond

	done := make(chan error, 1)
	go func() {
		done <- edgeviewCloud.verifyConfigurationsChanged()
	}()

	select {
	case err := <-done:
		assert.NotNil(t, err)
		assert.Contains(t, err.Error(), "Response code: 500")
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for goroutine to return error")
	}
}

func TestVerifyConfigurationsChanged_StopsOnContextAtTopOfLoop(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()

	uri := "localhost:8081"

	httpmock.RegisterResponder("GET", fmt.Sprintf("%s/honeypots", uri),
		func(req *http.Request) (*http.Response, error) {
			resp, err := httpmock.NewJsonResponse(200, &[]HoneypotConfigResponseDTO{
				{ID: "123456", Config: "apiVersion: \"v1\"\nprotocol: \"ssh\"\naddress: \":2222\"\n", TokenID: "1234567"},
			})
			if err != nil {
				return httpmock.NewStringResponse(500, ""), nil
			}
			return resp, nil
		},
	)

	edgeviewCloud := InitEdgeviewCloud(uri, "sdjdnklfjndslkjanfk", false)
	edgeviewCloud.client = client

	// Stop before verifyConfigurationsChanged starts.
	// The goroutine hits the ctx.Done() check at the top of the first loop iteration.
	edgeviewCloud.Stop()

	done := make(chan error, 1)
	go func() {
		done <- edgeviewCloud.verifyConfigurationsChanged()
	}()

	select {
	case err := <-done:
		assert.Nil(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for goroutine to stop at top of loop")
	}
}

func TestMapToEventDTO_WithHeaders(t *testing.T) {
	event := tracer.Event{
		DateTime: "2025-05-01T16:18:13Z",
		Headers:  `[Key: Content-Type, values: application/json]`,
	}
	edgeviewCloud := InitEdgeviewCloud("localhost:8081", "sdjdnklfjndslkjanfk", false)
	eventDTO, err := edgeviewCloud.mapToEventDTO(event)

	assert.Nil(t, err)
	assert.NotEmpty(t, eventDTO.Headers)
	assert.Contains(t, eventDTO.Headers, "Content-Type")
}

func TestMapToEventDTO(t *testing.T) {
	event := tracer.Event{
		DateTime:        "2025-05-01T16:18:13Z",
		RemoteAddr:      "1.1.1.1:12345",
		Protocol:        "SSH",
		Command:         "cd /tmp",
		CommandRaw:      `\xff`,
		CommandOutput:   "",
		Status:          "Interaction",
		Msg:             "New SSH Terminal Session",
		ID:              "4f104892-738f-47ac-950f-6afce1b742c7",
		Environ:         "qwerty",
		User:            "root",
		Password:        "root",
		Client:          "ssh",
		Cookies:         "qwerty",
		UserAgent:       "qwerty",
		HostHTTPRequest: "edgeview-honeypot.com",
		Body:            "qwerty",
		HTTPMethod:      "GET",
		RequestURI:      "/qwerty",
		Description:     "qwerty",
		SourceIp:        "1.1.1.1",
		SourcePort:      "12345",
		TLSServerName:   "edgeview-honeypot.com",
		Metadata:        map[string]string{"credential": "captured"},
	}
	edgeviewCloud := InitEdgeviewCloud("localhost:8081", "sdjdnklfjndslkjanfk", false)
	eventDTO, err := edgeviewCloud.mapToEventDTO(event)
	assert.Nil(t, err)

	assert.Equal(t, EventDTO{
		DateTime:        "2025-05-01T16:18:13Z",
		RemoteAddr:      "1.1.1.1:12345",
		Protocol:        "SSH",
		Command:         "cd /tmp",
		CommandRaw:      `\xff`,
		CommandOutput:   "",
		Status:          "Interaction",
		Msg:             "New SSH Terminal Session",
		ID:              "4f104892-738f-47ac-950f-6afce1b742c7",
		Environ:         "qwerty",
		User:            "root",
		Password:        "root",
		Client:          "ssh",
		Cookies:         "qwerty",
		UserAgent:       "qwerty",
		HostHTTPRequest: "edgeview-honeypot.com",
		Body:            "qwerty",
		HTTPMethod:      "GET",
		RequestURI:      "/qwerty",
		Description:     "qwerty",
		SourceIp:        "1.1.1.1",
		SourcePort:      "12345",
		TLSServerName:   "edgeview-honeypot.com",
		Metadata:        map[string]string{"credential": "captured"},
	}, eventDTO)
}

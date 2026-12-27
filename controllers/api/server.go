package api

import (
	"net/http"

	mid "github.com/gophish/gophish/middleware"
	"github.com/gophish/gophish/middleware/ratelimit"
	"github.com/gophish/gophish/models"
	"github.com/gophish/gophish/worker"
	"github.com/gorilla/mux"
)

// ServerOption is an option to apply to the API server.
type ServerOption func(*Server)

// Server represents the routes and functionality of the Gophish API.
// It's not a server in the traditional sense, in that it isn't started and
// stopped. Rather, it's meant to be used as an http.Handler in the
// AdminServer.
type Server struct {
	handler http.Handler
	worker  worker.Worker
	limiter *ratelimit.PostLimiter
}

// NewServer returns a new instance of the API handler with the provided
// options applied.
func NewServer(options ...ServerOption) *Server {
	defaultWorker, _ := worker.New()
	defaultLimiter := ratelimit.NewPostLimiter()
	as := &Server{
		worker:  defaultWorker,
		limiter: defaultLimiter,
	}
	for _, opt := range options {
		opt(as)
	}
	as.registerRoutes()
	return as
}

// WithWorker is an option that sets the background worker.
func WithWorker(w worker.Worker) ServerOption {
	return func(as *Server) {
		as.worker = w
	}
}

func WithLimiter(limiter *ratelimit.PostLimiter) ServerOption {
	return func(as *Server) {
		as.limiter = limiter
	}
}

func (as *Server) registerRoutes() {
	root := mux.NewRouter()
	root = root.StrictSlash(true)
	router := root.PathPrefix("/api/").Subrouter()
	router.Use(mid.RequireAPIKey)
	router.Use(mid.EnforceViewOnly)
	router.HandleFunc("/imap/", as.IMAPServer)
	router.HandleFunc("/imap/validate", as.IMAPServerValidate)
	router.HandleFunc("/reset", as.Reset)
	router.HandleFunc("/campaigns/", as.Campaigns)
	router.HandleFunc("/campaigns/summary", as.CampaignsSummary)
	router.HandleFunc("/campaigns/{id:[0-9]+}", as.Campaign)
	router.HandleFunc("/campaigns/{id:[0-9]+}/results", as.CampaignResults)
	router.HandleFunc("/campaigns/{id:[0-9]+}/timing", as.CampaignTiming)
	router.HandleFunc("/campaigns/{id:[0-9]+}/summary", as.CampaignSummary)
	router.HandleFunc("/campaigns/{id:[0-9]+}/complete", as.CampaignComplete)
	router.HandleFunc("/campaigns/{id:[0-9]+}/chain_funnel", as.CampaignChainFunnel)
	router.HandleFunc("/chains", as.ChainsList)
	router.HandleFunc("/groups/", as.Groups)
	router.HandleFunc("/groups/summary", as.GroupsSummary)
	router.HandleFunc("/groups/{id:[0-9]+}", as.Group)
	router.HandleFunc("/groups/{id:[0-9]+}/summary", as.GroupSummary)
	router.HandleFunc("/templates/", as.Templates)
	router.HandleFunc("/templates/{id:[0-9]+}", as.Template)
	router.HandleFunc("/pages/", as.Pages)
	router.HandleFunc("/pages/{id:[0-9]+}", as.Page)
	router.HandleFunc("/training/", as.TrainingPages)
	router.HandleFunc("/training/{id:[0-9]+}", as.TrainingPage)
	router.HandleFunc("/risk/users", as.RiskUsers)
	router.HandleFunc("/risk/groups", as.RiskGroups)
	router.HandleFunc("/risk/trend", as.RiskTrend)
	router.HandleFunc("/line_contacts", as.LineContacts)
	router.HandleFunc("/line_contacts/{id:[0-9]+}", as.LineContact)
	router.HandleFunc("/report_phish", as.ReportCredits)
	router.HandleFunc("/report_credits", as.ReportCredits)
	router.HandleFunc("/report_credits/leaderboard", as.ReporterLeaderboard)
	router.HandleFunc("/ade/recommend", as.ADERecommend)
	router.HandleFunc("/ade/policy", as.ADEPolicy)
	router.HandleFunc("/phishscale", as.PhishScale)
	router.HandleFunc("/ai/pretext", as.AIPretext)
	router.HandleFunc("/ai/quiz", as.AIQuiz)
	router.HandleFunc("/ai/chain", as.AIChain)
	router.HandleFunc("/ai/realism/priors", as.RealismPriors)
	router.HandleFunc("/ai/realism/chain/{id}", as.ChainRealism)
	router.HandleFunc("/attack/navigator", as.AttackNavigator)
	router.HandleFunc("/dashboard/overview", as.DashboardOverview)
	router.HandleFunc("/consent", as.RecipientConsentHandler)
	router.HandleFunc("/experiments", as.Experiments)
	router.HandleFunc("/experiments/{id:[0-9]+}", as.Experiment)
	router.HandleFunc("/experiments/{id:[0-9]+}/conclude", as.ExperimentConclude)
	router.HandleFunc("/experiments/{id:[0-9]+}/results", as.ExperimentResults)
	router.HandleFunc("/risk/explain", as.RiskExplain)
	router.HandleFunc("/risk/forecast", as.RiskForecast)
	router.HandleFunc("/attack/gaps", as.AttackGaps)
	router.HandleFunc("/mastery", as.Mastery)
	router.HandleFunc("/recipients/purge", as.RecipientPurge)
	router.HandleFunc("/chains/bundle", as.ChainBundle)
	router.HandleFunc("/metrics", as.Metrics)
	router.HandleFunc("/qr", as.QRCode)
	router.HandleFunc("/smtp/", as.SendingProfiles)
	router.HandleFunc("/smtp/{id:[0-9]+}", as.SendingProfile)
	router.HandleFunc("/users/", mid.Use(as.Users, mid.RequirePermission(models.PermissionModifySystem)))
	router.HandleFunc("/users/{id:[0-9]+}", mid.Use(as.User))
	router.HandleFunc("/util/send_test_email", as.SendTestEmail)
	router.HandleFunc("/import/group", as.ImportGroup)
	router.HandleFunc("/import/email", as.ImportEmail)
	router.HandleFunc("/import/site", as.ImportSite)
	router.HandleFunc("/webhooks/", mid.Use(as.Webhooks, mid.RequirePermission(models.PermissionModifySystem)))
	router.HandleFunc("/webhooks/{id:[0-9]+}/validate", mid.Use(as.ValidateWebhook, mid.RequirePermission(models.PermissionModifySystem)))
	router.HandleFunc("/webhooks/{id:[0-9]+}", mid.Use(as.Webhook, mid.RequirePermission(models.PermissionModifySystem)))
	as.handler = router
}

func (as *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	as.handler.ServeHTTP(w, r)
}

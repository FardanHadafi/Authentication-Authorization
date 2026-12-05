package shared

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/sony/gobreaker/v2"
	"github.com/wneessen/go-mail"
)

type EmailSender interface {
	SendVerificationEmail(ctx context.Context, toEmail, fullName, verificationLink string) error
	SendResetPasswordEmail(ctx context.Context, toEmail, fullName, resetLink string) error
	SendResendVerificationEmail(ctx context.Context, toEmail, fullName, verificationLink string) error
}

type MailerConfig struct {
	Host      string
	Port      int
	From      string
	Username  string
	Password  string
	TLSPolicy string // "mandatory", "opportunistic", "none"
	Timeout   time.Duration
}

type mailer struct {
	cfg MailerConfig
	cb  *gobreaker.CircuitBreaker[any]
}

type emailTemplateData struct {
	FullName   string
	ActionLink string
}

var (
	verificationEmailTmpl = template.Must(template.New("verification").Parse(`<!DOCTYPE html>
<html>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #1e293b; max-width: 600px; margin: 0 auto; padding: 20px;">
	<h2 style="color: #0f172a;">Halo, {{.FullName}}!</h2>
	<p>Terima kasih telah mendaftar. Silakan klik tombol di bawah ini untuk memverifikasi akun Anda:</p>
	<p style="margin: 24px 0;">
		<a href="{{.ActionLink}}" style="background-color: #2563eb; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 6px; font-weight: bold; display: inline-block;">
			Verifikasi Akun Saya
		</a>
	</p>
	<p style="font-size: 13px; color: #64748b;">
		Jika tombol di atas tidak berfungsi, salin dan buka tautan berikut di browser Anda:<br>
		<a href="{{.ActionLink}}" style="color: #2563eb; word-break: break-all;">{{.ActionLink}}</a>
	</p>
</body>
</html>`))

	resetPasswordEmailTmpl = template.Must(template.New("reset_password").Parse(`<!DOCTYPE html>
<html>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #1e293b; max-width: 600px; margin: 0 auto; padding: 20px;">
	<h2 style="color: #0f172a;">Halo, {{.FullName}}!</h2>
	<p>Kami menerima permintaan untuk mereset kata sandi akun Anda. Silakan klik tombol di bawah ini untuk membuat kata sandi baru:</p>
	<p style="margin: 24px 0;">
		<a href="{{.ActionLink}}" style="background-color: #2563eb; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 6px; font-weight: bold; display: inline-block;">
			Reset Kata Sandi
		</a>
	</p>
	<p style="font-size: 13px; color: #64748b;">
		Tautan ini hanya berlaku selama <strong>15 menit</strong>. Jika Anda tidak pernah meminta reset kata sandi, Anda dapat mengabaikan email ini dengan aman.
	</p>
	<hr style="border: none; border-top: 1px solid #e2e8f0; margin: 24px 0;" />
	<p style="font-size: 13px; color: #64748b;">
		Jika tombol di atas tidak berfungsi, salin dan buka tautan berikut di browser Anda:<br>
		<a href="{{.ActionLink}}" style="color: #2563eb; word-break: break-all;">{{.ActionLink}}</a>
	</p>
</body>
</html>`))
)

// NewMailer creates an EmailSender with development-friendly defaults.
func NewMailer(host string, port int, from string) EmailSender {
	return NewMailerWithConfig(MailerConfig{
		Host:      host,
		Port:      port,
		From:      from,
		TLSPolicy: "opportunistic",
		Timeout:   10 * time.Second,
	})
}

// NewMailerWithConfig creates a production-hardened EmailSender with SMTP auth, TLS policy, timeout, and circuit breaker.
func NewMailerWithConfig(cfg MailerConfig) EmailSender {
	if cfg.Port <= 0 {
		cfg.Port = 1025
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.TLSPolicy == "" {
		cfg.TLSPolicy = "opportunistic"
	}

	cbSettings := gobreaker.Settings{
		Name:        "SMTP-CircuitBreaker",
		MaxRequests: 3,
		Timeout:     30 * time.Second,
		ReadyToTrip: func(counts gobreaker.Counts) bool {
			return counts.ConsecutiveFailures >= 3
		},
	}

	return &mailer{
		cfg: cfg,
		cb:  gobreaker.NewCircuitBreaker[any](cbSettings),
	}
}

func renderEmailTemplate(tmpl *template.Template, fullName, actionLink string) (string, error) {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, emailTemplateData{
		FullName:   fullName,
		ActionLink: actionLink,
	}); err != nil {
		return "", fmt.Errorf("render email template: %w", err)
	}
	return buf.String(), nil
}

func resolveTLSPolicy(policy string) mail.TLSPolicy {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "mandatory":
		return mail.TLSMandatory
	case "none":
		return mail.NoTLS
	default:
		return mail.TLSOpportunistic
	}
}

func (m *mailer) send(ctx context.Context, toMail, subject, htmlBody string) error {
	if ctx == nil {
		ctx = context.Background()
	}

	sendCtx, cancel := context.WithTimeout(ctx, m.cfg.Timeout)
	defer cancel()

	_, err := m.cb.Execute(func() (any, error) {
		msg := mail.NewMsg()
		if err := msg.From(m.cfg.From); err != nil {
			return nil, fmt.Errorf("invalid from address: %w", err)
		}
		if err := msg.To(toMail); err != nil {
			return nil, fmt.Errorf("invalid to address: %w", err)
		}
		msg.Subject(subject)
		msg.SetBodyString(mail.TypeTextHTML, htmlBody)

		opts := []mail.Option{
			mail.WithPort(m.cfg.Port),
			mail.WithTimeout(m.cfg.Timeout),
			mail.WithTLSPolicy(resolveTLSPolicy(m.cfg.TLSPolicy)),
		}
		if m.cfg.Username != "" || m.cfg.Password != "" {
			opts = append(opts,
				mail.WithSMTPAuth(mail.SMTPAuthPlain),
				mail.WithUsername(m.cfg.Username),
				mail.WithPassword(m.cfg.Password),
			)
		}

		client, err := mail.NewClient(m.cfg.Host, opts...)
		if err != nil {
			return nil, fmt.Errorf("failed to create SMTP client: %w", err)
		}

		if err := client.DialAndSendWithContext(sendCtx, msg); err != nil {
			return nil, fmt.Errorf("failed to send email via SMTP: %w", err)
		}

		return nil, nil
	})
	return err
}

func (m *mailer) SendVerificationEmail(ctx context.Context, toMail, fullName, verificationLink string) error {
	body, err := renderEmailTemplate(verificationEmailTmpl, fullName, verificationLink)
	if err != nil {
		return err
	}
	return m.send(ctx, toMail, "Verifikasi Email Akun Anda", body)
}

func (m *mailer) SendResetPasswordEmail(ctx context.Context, toMail, fullName, resetLink string) error {
	body, err := renderEmailTemplate(resetPasswordEmailTmpl, fullName, resetLink)
	if err != nil {
		return err
	}
	return m.send(ctx, toMail, "Instruksi Reset Kata Sandi Akun Anda", body)
}

func (m *mailer) SendResendVerificationEmail(ctx context.Context, toMail, fullName, verificationLink string) error {
	body, err := renderEmailTemplate(verificationEmailTmpl, fullName, verificationLink)
	if err != nil {
		return err
	}
	return m.send(ctx, toMail, "Verifikasi Email Akun Anda", body)
}

package cli

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/joeg-ita/chark/internal/prompt"
	"github.com/joeg-ita/chark/pkg/api"
)

func (c *CLI) webhookList() error {
	var l api.WebhookList
	if err := c.callProject("GET", nil, &l, "webhooks"); err != nil {
		return err
	}
	return c.show(l.Items, []string{"NAME", "HOST", "FORMAT", "THRESHOLD", "UPDATED", "BY"}, rows(l.Items, func(w api.Webhook) []string {
		return []string{w.Name, w.Host, w.Format, w.Threshold, when(&w.UpdatedAt), w.CreatedBy}
	}))
}

type webhookSetCmd struct {
	cli       *CLI
	Format    string `long:"format" choice:"json" choice:"slack" description:"json: signed, for a program; slack: a text, also for the services compatible with it. Default: json"`
	Threshold string `long:"threshold" choice:"critical" choice:"high" choice:"medium" choice:"low" choice:"unknown" choice:"kev" description:"lowest severity to tell about; the exploited vulnerabilities always are, and with kev only those. Default: high"`
	KeepURL   bool   `long:"keep-url" description:"change an existing webhook without giving its URL again"`
	NewSecret bool   `long:"new-secret" description:"replace the secret of the signature"`
	Args      struct {
		Name string `positional-arg-name:"name" description:"lower-case letters, digits and dashes" required:"yes"`
	} `positional-args:"yes"`
}

// Execute implements flags.Commander.
func (w *webhookSetCmd) Execute([]string) error {
	c := w.cli
	in := api.SetWebhookRequest{Format: w.Format, Threshold: w.Threshold, NewSecret: w.NewSecret}
	if !w.KeepURL {
		u, err := prompt.Secret(c.Stdin, c.Stderr, "URL of "+w.Args.Name, false)
		if err != nil {
			return err
		}
		if u == "" {
			return errors.New("no URL: give it, or use --keep-url")
		}
		in.URL = u
	}
	var out api.Webhook
	if err := c.callProject("PUT", in, &out, "webhooks", w.Args.Name); err != nil {
		return err
	}
	if c.global.JSON {
		return c.show(out, nil, nil)
	}
	fmt.Fprintf(c.Stderr, "webhook %s saved\n", w.Args.Name)
	if out.Secret != "" {
		fmt.Fprintln(c.Stderr, "Secret of the signature, shown only now:")
		fmt.Fprintln(c.Stdout, printable(out.Secret))
	}
	return nil
}

func (c *CLI) webhookRemove(name string) error {
	return c.done(c.callProject("DELETE", nil, nil, "webhooks", name), "webhook %s removed", name)
}

func (c *CLI) webhookTest(name string) error {
	var out api.WebhookTest
	if err := c.callProject("POST", nil, &out, "webhooks", name, "test"); err != nil {
		return err
	}
	if !out.Delivered {
		return fmt.Errorf("the message was not delivered: %s", printable(out.Error))
	}
	return c.done(nil, "message delivered to %s", name)
}

func (c *CLI) webhookDeliveries(name string) error {
	var l api.WebhookDeliveryList
	if err := c.callProject("GET", nil, &l, "webhooks", name, "deliveries"); err != nil {
		return err
	}
	return c.show(l.Items, []string{"CREATED", "STATUS", "ATTEMPTS", "NEXT", "ERROR"}, rows(l.Items, func(d api.WebhookDelivery) []string {
		return []string{when(&d.CreatedAt), d.Status, strconv.Itoa(d.Attempts), when(d.NextAt), d.Error}
	}))
}

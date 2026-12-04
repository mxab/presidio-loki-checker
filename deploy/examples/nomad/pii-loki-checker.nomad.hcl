# Hourly batch run. Finds Presidio via Nomad service discovery.
job "pii-loki-checker" {
  type = "batch"

  periodic {
    crons            = ["7 * * * *"] # last-hour with lag 5m is complete at :05
    time_zone        = "UTC"
    prohibit_overlap = true
  }

  group "checker" {
    count = 1

    restart {
      attempts = 0 # exit code 1 = PII found; don't rerun
      mode     = "fail"
    }

    reschedule {
      attempts  = 0
      unlimited = false
    }

    task "checker" {
      driver = "docker"

      config {
        image = "registry.example.com/pii-loki-checker:0.1.0"
        args  = ["run", "--config", "/local/config.yaml", "--window", "last-hour"]
      }

      # Presidio address from service discovery (first healthy instance).
      template {
        destination = "local/presidio.env"
        env         = true
        data        = <<-EOT
          {{- range $i, $s := nomadService "presidio-analyzer" }}{{ if eq $i 0 }}
          PII_PRESIDIO__URL=http://{{ $s.Address }}:{{ $s.Port }}
          {{- end }}{{ end }}
        EOT
      }

      # Secrets from Nomad Variables (nomad var put nomad/jobs/pii-loki-checker loki_password=... hash_key=...)
      template {
        destination = "secrets/checker.env"
        env         = true
        data        = <<-EOT
          {{- with nomadVar "nomad/jobs/pii-loki-checker" }}
          PII_LOKI__AUTH__PASSWORD={{ .loki_password }}
          PII_HASH_KEY={{ .hash_key }}
          {{- end }}
        EOT
      }

      template {
        destination = "local/config.yaml"
        data        = <<-EOT
          loki:
            url: http://loki.service.consul:3100
            auth: {type: basic, username: pii-checker}
          presidio:
            concurrency: 32
          window: last-hour
          lag: 5m
          targets:
            - name: prod
              query: '{namespace="prod"}'
              languages: [en, de]
              entities: [EMAIL_ADDRESS, PHONE_NUMBER, CREDIT_CARD, IBAN_CODE, IP_ADDRESS, PERSON, DE_TAX_ID]
              metric_labels: [namespace, app]
          sinks:
            - type: stdout_json
            - type: pushgateway
              url: http://pushgateway.service.consul:9091
        EOT
      }

      resources {
        cpu    = 500
        memory = 512
      }
    }
  }
}

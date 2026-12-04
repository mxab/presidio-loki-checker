# Presidio analyzer as a long-running service, registered in Nomad service discovery.
job "presidio-analyzer" {
  type = "service"

  group "analyzer" {
    count = 2

    network {
      port "http" { to = 3000 }
    }

    service {
      name     = "presidio-analyzer"
      provider = "nomad"
      port     = "http"

      check {
        type     = "http"
        path     = "/health"
        interval = "10s"
        timeout  = "3s"
      }
    }

    task "analyzer" {
      driver = "docker"

      config {
        image = "registry.example.com/pii-loki-checker/presidio-analyzer:0.1.0"
        ports = ["http"]
      }

      env {
        WORKERS = "2"
      }

      resources {
        cpu    = 1000
        memory = 3072 # two spaCy "lg" models per worker
      }
    }
  }
}

.PHONY: install run lab demo test scan docker clean
install:      ; pip install -r requirements.txt
run:          ; python -m socsim serve
lab:          ; python lab/vulnapp/app.py
demo:         ; python -m socsim simulate apt_campaign
scan:         ; python -m socsim scan http://127.0.0.1:5001/ --profile web --report reports/lab-report.html
test:         ; python -m pytest -q
docker:       ; docker compose up --build
clean:        ; rm -rf data/*.db* data/blocklist.txt logs/*.log logs/*.jsonl reports/*

# Approved AI Tools List
Tucker Payment Processing (fictional) - TPP-AI-03 · Under the AI Acceptable Use Standard (TPP-AI-02) · Owner: Michael Cunningham · Reviewed 2026

## How to read this list
Each tool is approved only for the uses and the highest data classification shown. Approval is for the company account or service described, never for a personal or free account on the same tool. Anything not on this list is not approved; request it through AI intake (TPP-AI-05). The list is reviewed quarterly and whenever a supplier changes its data terms.

## Google Gemini API (paid service)
Status: Approved for production. Supplier: Google. Inventory entries: AI-001, AI-002, AI-004, AI-005.
Approved use: the model behind the company's three AI systems, the AI chatbot, the AI SOC and the AI GRC analyst, called only from the company's own server code.
Highest data classification: Confidential (fictional customer data on this demonstration site). Restricted data is blocked from reaching the model by design.
Conditions: paid service only, under which prompts and outputs are not used to train Google's models; API key held only in the server's environment file and never in code; spending capped daily and monthly in the company's code with a hard budget limit at Google behind it; model name pinned in configuration so a model change is a deliberate, reviewed change.

## Claude Code (Anthropic)
Status: Approved for development. Supplier: Anthropic. Inventory entry: AI-003.
Approved use: AI-assisted software development for the company's website and tools: writing, explaining and refactoring code, writing tests and documentation.
Highest data classification: Internal. The repository is public and contains no secrets or real customer data.
Conditions: no secrets, production data or customer data in prompts; every change reviewed by a person and passed through the automated tests, CodeQL code scanning, secret scanning and dependency checks before merge; changes deployed to staging before production.

## Not approved
Personal or free accounts on any AI service, for any company data. Consumer AI browser extensions and meeting note-takers. AI features inside other software that have not been through intake. Any AI tool for Restricted data, without exception.

## Requesting a new tool
Submit an AI intake request (TPP-AI-05) with the business purpose, the data it would see and the supplier's data terms. The request is tiered, assessed and, if approved, added here with its conditions and an inventory entry.

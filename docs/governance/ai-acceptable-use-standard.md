# AI Acceptable Use Standard
Tucker Payment Processing (fictional) - Standard TPP-AI-02 · Under the AI Governance Policy (TPP-AI-00) · Owner: Michael Cunningham · 2026

## Who this applies to
Everyone who works for or on behalf of Tucker Payment Processing: employees, contractors and anyone given access to company systems or data. It covers every AI tool, including chat assistants, coding assistants, AI features inside other software, browser extensions and AI on personal devices when used for company work.

## The short version
Use approved AI tools only, through your company account. Never put card data, customer information, secrets or confidential company information into an AI tool that is not approved for that classification. Check AI output before you use it; you are responsible for anything you send, ship or decide with AI's help. Tell people when they are dealing with AI. If you are unsure, ask before you paste.

## Approved tools
Only tools on the Approved AI Tools List (TPP-AI-03) may be used for company work, and only for the uses and data classifications listed there. Personal or free accounts on any AI service may not be used for company work, even for tools that are approved through a company account, because personal accounts can keep and train on what you type. To use a tool that is not on the list, submit an intake request (TPP-AI-05). AI features that a vendor adds to software the company already uses are not approved until they go through intake.

## What data can go into an AI tool
Restricted data (full card numbers, card security codes, PINs, government identifiers, passwords, API keys, encryption keys and other secrets) may never be entered into any AI tool, approved or not. The company's AI systems are built so that this data never reaches the model.
Confidential data (customer names and contact details, transaction details, unreleased business plans, security findings, contracts) may only go into tools approved for Confidential data, through a company account with data retention and model training turned off.
Internal data (internal procedures, non-sensitive project notes, source code without secrets) may go into tools approved for Internal data.
Public data (published web pages, public documentation, the public code repository) may go into any approved tool.
When data of different classifications is mixed, the highest classification applies.

## Prohibited uses
Do not use AI to make or recommend a decision about a person's account, money, credit, employment or eligibility without a human reviewing it. Do not use AI to monitor, profile or score employees or customers. Do not use AI to generate content that impersonates a real person or organization, or deceptive content of any kind. Do not use AI to get around a security control, test systems you are not authorized to test, or write malicious code. Do not upload third-party content the company has no right to use. Do not connect an AI tool to company systems, email or files without an approved intake.

## Human review of AI output
AI output is a draft until a person checks it. Check facts, figures and references against a trusted source before relying on them, because AI can state false things confidently (confabulation). AI-written content sent to a customer, regulator or partner must be reviewed by the person sending it. AI must never be the only reviewer of anything that affects a customer's money or data.

## AI-assisted coding
AI-generated code is reviewed by a person and must pass the same automated tests and security checks as any other code before it is merged (on this site: the test suite, CodeQL code scanning, secret scanning and dependency checks). Never paste secrets, production data or customer data into a coding assistant. Check that AI-suggested packages actually exist and are the ones intended, because attackers publish look-alike packages. The developer who merges the code owns it.

## Disclosure and labeling
Customers must be told when they are talking to AI. Published content that is mostly AI-generated and could be mistaken for human work is labeled. Do not present AI output as the independent work of a named person when it is not.

## Intellectual property
Do not enter third-party copyrighted material, trade secrets or confidential material from other companies into AI tools. Review AI output for content that may belong to someone else before publishing it.

## Reporting problems
Report at once to the Owner any AI output that is harmful, exposes data or seems manipulated, any data entered into the wrong tool by mistake, and any AI tool in use that is not on the approved list. Reporting a mistake promptly is never a disciplinary matter; hiding one is.

## Training, acknowledgment and monitoring
Everyone completes AI literacy training before using AI for company work and yearly after that, and acknowledges this standard. The company may block unapproved AI sites and tools, inspect traffic to AI services for restricted data and review AI tool usage to enforce this standard. Breaches may lead to loss of access and disciplinary action.

## How this is enforced on the company's own AI
The company's own AI systems enforce the data rules in code rather than relying on people: the AI chatbot's output filter masks anything resembling a full card number, Social Security number or secret key, card numbers are never collected, and its tools are read-only and limited to the verified customer's own records. See the AI Assistant Use Policy (TPP-AI-01) and the site's OWASP Top 10 for LLM Applications write-up.

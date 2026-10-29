"""agent-least-privilege: learn-then-enforce authorization policies for LLM agents.

Modules:
    spec    -- argument roles per tool (which arguments are destinations)
    policy  -- policy levels, learning from traces, Cedar generation and evaluation
    trace   -- trace collector that records every tool call at AgentDojo's runtime
"""

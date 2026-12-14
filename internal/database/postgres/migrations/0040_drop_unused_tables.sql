-- Tables no code path reads or writes. Dependents are dropped before the
-- tables they reference, so no CASCADE is needed.
DROP TABLE IF EXISTS harness.process_details;
DROP TABLE IF EXISTS harness.conversation_group_mappings;
DROP TABLE IF EXISTS harness.attack_chain_edges;
DROP TABLE IF EXISTS harness.attack_chain_nodes;
DROP TABLE IF EXISTS harness.messages;
DROP TABLE IF EXISTS harness.conversation_groups;
DROP TABLE IF EXISTS harness.conversations;

DROP TABLE IF EXISTS harness.batch_task_member_results;
DROP TABLE IF EXISTS harness.batch_tasks;
DROP TABLE IF EXISTS harness.batch_task_queues;
DROP TABLE IF EXISTS harness.agent_group_members;
DROP TABLE IF EXISTS harness.agent_groups;
DROP TABLE IF EXISTS harness.agents;

DROP TABLE IF EXISTS harness.sandbox_hosts;
DROP TABLE IF EXISTS harness.backend_context_budgets;
DROP TABLE IF EXISTS harness.backend_secret_events;
DROP TABLE IF EXISTS harness.traces;
DROP TABLE IF EXISTS harness.engagement_context_pins;
DROP TABLE IF EXISTS harness.target_notes;

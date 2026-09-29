# SecureDev Pentest — Lesson 10: Capstone Project

*   **Lesson Objective:** To integrate development, security, and testing into a single end-to-end workflow.
*   **Exercise Goal:** Build a new "Private Messaging" feature for the blog, secure it, and then perform a "Self-Audit."

---

## Story Context: "The Security Lifecycle"

You have mastered the offensive side of security. Now, it's time to bring it all together. In the real world, security is not a one-time event; it's a continuous lifecycle.

In this Capstone Project, you will act as both the **Developer** and the **Tester**. You will build a new feature, implement the defenses you learned in the early weeks, and then try to break your own code. This "Self-Audit" ensures that you understand the continuous feedback loop between building and breaking.

---

## Starter Code Description

A "Phase 1" minimal codebase for a private messaging system is provided in `app.py`.

---

## Student Tasks

1.  **Phase 1 (Build):** Implement the `send_message` and `view_messages` features with basic database storage.
2.  **Phase 2 (Secure):** Apply the "Defensive" concepts: Input validation, password hashing, and CSRF protection.
3.  **Phase 3 (Audit):** Perform a mini-pentest on your own feature. Can you find an IDOR or XSS?
4.  **Phase 4 (Report):** Write a final summary of your development and testing process in `docs/capstone_summary.md`.

---

## Expected Outcomes

*   A fully secured, audited, and documented feature that demonstrates mastery of the entire module.
*   A holistic understanding of the Secure Software Development Lifecycle (SSDLC).

---

## Security Concept Applied

Secure Software Development Lifecycle (SSDLC).

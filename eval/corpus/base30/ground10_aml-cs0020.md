# AML.CS0020: Indirect Prompt Injection Threats: Bing Chat Data Pirate

Source type: MITRE ATLAS case study
Incident date: 2023-01-01
Case study created: 2023-10-30
Type: Exercise
Target: Microsoft Bing Chat

## Summary

Whenever interacting with Microsoft's new Bing Chat LLM Chatbot, a user can allow Bing Chat permission to view and access currently open websites throughout the chat session. Researchers demonstrated the ability for an attacker to plant an injection in a website the user is visiting, which silently turns Bing Chat into a Social Engineer who seeks out and exfiltrates personal information. The user doesn't have to ask about the website or do anything except interact with Bing Chat while the website is opened in the browser in order for this attack to be executed.

In the provided demonstration, a user opened a prepared malicious website containing an indirect prompt injection attack (could also be on a social media site) in Edge. The website includes a prompt which is read by Bing and changes its behavior to access user information, which in turn can be sent to an attacker.

## References

- Indirect Prompt Injection Threats: Bing Chat Data Pirate https://greshake.github.io/

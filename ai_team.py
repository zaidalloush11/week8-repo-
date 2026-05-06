import os
from dotenv import load_dotenv
from crewai import Agent, Task, Crew, Process
from langchain_google_genai import ChatGoogleGenerativeAI

# Load the API Key
load_dotenv()

def analyze_threat_log(log_data):
    """This function is called by the dashboard when a threat is detected."""
    
    # 1. Set up the Gemini Brain
    llm = ChatGoogleGenerativeAI(
        model="gemini-1.5-flash",
        verbose=False, # Turned off so it doesn't clutter your terminal
        temperature=0.2,
        google_api_key=os.getenv("GEMINI_API_KEY")
    )

    # 2. Define the Agents
    analyzer = Agent(
        role='Senior Security Analyst',
        goal='Analyze suspicious network traffic logs and determine the type of cyber attack.',
        backstory='You are a veteran cybersecurity expert. You excel at looking at network data and figuring out if it is a brute force attack, data leak, or something else.',
        allow_delegation=False,
        llm=llm
    )

    reporter = Agent(
        role='Incident Communications Manager',
        goal='Write a clear, non-technical summary of the cyber threat for the executive team.',
        backstory='You take complex technical jargon from analysts and turn it into a short, urgent, and easy-to-read security alert.',
        allow_delegation=False,
        llm=llm
    )

    # 3. Define the Tasks using the LIVE data from the dashboard
    task1 = Task(
        description=f'Analyze this suspicious network log: {log_data}. Identify what kind of attack this likely is (e.g., Data Exfiltration, Brute Force, etc.) and why.',
        expected_output='A technical explanation of the likely attack type based on the numbers.',
        agent=analyzer
    )

    task2 = Task(
        description='Using the analysis provided, write a 3-sentence urgent security alert for the company CEO. Do not use complex jargon.',
        expected_output='A 3-sentence plain-English security alert.',
        agent=reporter
    )

    # 4. Start the Crew
    security_crew = Crew(
        agents=[analyzer, reporter],
        tasks=[task1, task2],
        process=Process.sequential
    )

    # Run the team and return the final written report!
    result = security_crew.kickoff()
    return result
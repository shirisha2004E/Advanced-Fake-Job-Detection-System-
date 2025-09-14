from flask import Flask, render_template, request, jsonify
import re
from textblob import TextBlob
import numpy as np

app = Flask(__name__)

# Fake company database (in a real app, use a proper database)
FAKE_COMPANIES = {
    "dream careers inc": "Known fake recruiter",
    "global talent seekers": "Reported scam operation",
    "quick hire solutions": "Multiple fake job reports"
}

# Suspicious keywords
SUSPICIOUS_KEYWORDS = [
    "work from home", "no experience needed", "earn money fast",
    "immediate start", "send your bank details", "pay a small fee",
    "money transfer", "western union", "cashier's check",
    "admin assistant", "data entry clerk", "mystery shopper"
]

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze_job():
    data = request.json
    
    # Initialize results
    features = []
    risk_score = 0
    max_score = 0
    
    # 1. Check company name
    company_risk = check_company(data.get('company', '').lower())
    features.append({
        "name": "Company Verification",
        "value": company_risk['message'],
        "risk": company_risk['risk']
    })
    risk_score += company_risk['score']
    max_score += company_risk['max_score']
    
    # 2. Analyze job description
    desc_analysis = analyze_description(data.get('description', ''))
    features.extend(desc_analysis['features'])
    risk_score += desc_analysis['score']
    max_score += desc_analysis['max_score']
    
    # 3. Check salary
    salary_analysis = check_salary(data.get('salary', ''))
    features.append({
        "name": "Salary Analysis",
        "value": salary_analysis['message'],
        "risk": salary_analysis['risk']
    })
    risk_score += salary_analysis['score']
    max_score += salary_analysis['max_score']
    
    # 4. Check grammar (using TextBlob)
    grammar_analysis = check_grammar(data.get('description', ''))
    features.append({
        "name": "Grammar Quality",
        "value": grammar_analysis['message'],
        "risk": grammar_analysis['risk']
    })
    risk_score += grammar_analysis['score']
    max_score += grammar_analysis['max_score']
    
    # Calculate overall risk
    confidence = min(100, max(0, int((risk_score / max_score) * 100))) if max_score > 0 else 0
    
    if confidence > 70:
        is_fake = "high"
    elif confidence > 40:
        is_fake = "medium"
    else:
        is_fake = "low"
    
    return jsonify({
        "is_fake": is_fake,
        "confidence": confidence,
        "features": features
    })

def check_company(company_name):
    if not company_name:
        return {
            "message": "No company name provided",
            "risk": "medium",
            "score": 5,
            "max_score": 10
        }
    
    if company_name in FAKE_COMPANIES:
        return {
            "message": f"Company flagged: {FAKE_COMPANIES[company_name]}",
            "risk": "high",
            "score": 10,
            "max_score": 10
        }
    
    # Check for generic company names
    if re.search(r'(recruit|career|staff|talent|global|solution)s?$', company_name):
        return {
            "message": "Generic company name - verify authenticity",
            "risk": "medium",
            "score": 3,
            "max_score": 10
        }
    
    return {
        "message": "Company name appears legitimate",
        "risk": "low",
        "score": 0,
        "max_score": 10
    }

def analyze_description(description):
    description = description.lower()
    features = []
    score = 0
    max_score = 0
    
    # Check for suspicious keywords
    found_keywords = []
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in description:
            found_keywords.append(keyword)
    
    if found_keywords:
        features.append({
            "name": "Suspicious Keywords",
            "value": f"Found: {', '.join(found_keywords)}",
            "risk": "high" if len(found_keywords) > 2 else "medium"
        })
        score += len(found_keywords) * 3
        max_score += len(SUSPICIOUS_KEYWORDS) * 3
    
    # Check for personal info requests
    personal_info_requests = re.findall(
        r'(bank account|social security|ssn|credit card|passport|driver.?s? license)',
        description
    )
    
    if personal_info_requests:
        features.append({
            "name": "Personal Info Request",
            "value": f"Requests: {', '.join(set(personal_info_requests))}",
            "risk": "high"
        })
        score += 15
        max_score += 15
    
    # Check for urgency
    urgency_words = re.findall(
        r'(immediate|urgent|quick|fast|asap|right away|apply now)',
        description
    )
    
    if len(urgency_words) > 3:
        features.append({
            "name": "Urgency Indicators",
            "value": f"Multiple urgency words: {len(urgency_words)}",
            "risk": "medium"
        })
        score += 5
        max_score += 5
    
    return {
        "features": features,
        "score": score,
        "max_score": max_score
    }

def check_salary(salary_text):
    if not salary_text:
        return {
            "message": "No salary information provided",
            "risk": "low",
            "score": 0,
            "max_score": 10
        }
    
    # Extract numbers from salary text
    numbers = re.findall(r'\d{3,}', salary_text)
    if not numbers:
        return {
            "message": "Unclear salary information",
            "risk": "medium",
            "score": 3,
            "max_score": 10
        }
    
    # Get the highest mentioned number (assuming it's the salary)
    max_num = max(map(int, numbers))
    
    if max_num > 200000:  # Unrealistically high salary
        return {
            "message": f"Unusually high salary: ${max_num:,}",
            "risk": "high",
            "score": 8,
            "max_score": 10
        }
    elif max_num < 20000:  # Unrealistically low salary
        return {
            "message": f"Very low salary: ${max_num:,}",
            "risk": "medium",
            "score": 4,
            "max_score": 10
        }
    
    return {
        "message": f"Reasonable salary: ${max_num:,}",
        "risk": "low",
        "score": 0,
        "max_score": 10
    }

def check_grammar(text):
    if not text:
        return {
            "message": "No text to analyze",
            "risk": "low",
            "score": 0,
            "max_score": 10
        }
    
    blob = TextBlob(text)
    # Get the proportion of correctly spelled words
    correct_spelling = sum(1 for word in blob.words if word.spellcheck()[0][1] > 0.9) / len(blob.words)
    
    if correct_spelling < 0.7:
        return {
            "message": f"Poor spelling ({int(correct_spelling*100)}% correct)",
            "risk": "high",
            "score": 8,
            "max_score": 10
        }
    elif correct_spelling < 0.9:
        return {
            "message": f"Some spelling issues ({int(correct_spelling*100)}% correct)",
            "risk": "medium",
            "score": 4,
            "max_score": 10
        }
    
    return {
        "message": f"Good spelling ({int(correct_spelling*100)}% correct)",
        "risk": "low",
        "score": 0,
        "max_score": 10
    }

if __name__ == '__main__':
    app.run(debug=True)
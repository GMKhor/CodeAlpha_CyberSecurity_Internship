
// Footer Year
document.getElementById("year").textContent =
    new Date().getFullYear();

// Phishing Awareness Quiz
const questions = [
    {
        question: "What is phishing?",
        options: [
            "A type of cyber attack",
            "A programming language",
            "A computer hardware device",
            "A security update"
        ],
        answer: 0
    },
    {
        question: "Which is a warning sign of a phishing email?",
        options: [
            "Expected email from a known contact",
            "Urgent request for sensitive information",
            "Normal company newsletter",
            "Regular software notification"
        ],
        answer: 1
    },
    {
        question: "What does Smishing mean?",
        options: [
            "Email phishing",
            "Voice phishing",
            "SMS phishing",
            "Website hosting"
        ],
        answer: 2
    },
    {
        question: "What should you do with a suspicious link?",
        options: [
            "Click immediately",
            "Forward it to everyone",
            "Enter your password",
            "Avoid clicking and verify it"
        ],
        answer: 3
    },
    {
        question: "Which practice improves account security?",
        options: [
            "Sharing passwords",
            "Using Multi-Factor Authentication",
            "Using the same password everywhere",
            "Disabling security updates"
        ],
        answer: 1
    }
];

let currentQuestion = 0;
let score = 0;
let answered = false;

const startButton = document.getElementById("startQuiz");
const quizArea = document.getElementById("quizArea");

startButton.addEventListener("click", function () {

    currentQuestion = 0;
    score = 0;

    startButton.style.display = "none";

    showQuestion();
});

function showQuestion() {

    answered = false;

    const q = questions[currentQuestion];

    quizArea.innerHTML = `
        <h3>Question ${currentQuestion + 1}
        of ${questions.length}</h3>

        <h4>${q.question}</h4>

        <div class="quiz-options">

            ${q.options.map((option, index) => `
                <button class="quiz-option"
                data-index="${index}">
                    ${option}
                </button>
            `).join("")}

        </div>

        <p id="quizFeedback" aria-live="polite"></p>

        <button id="nextQuestion" class="btn primary"
        style="display:none; margin-top:20px;">
            ${currentQuestion === questions.length - 1
                ? "See Results"
                : "Next Question →"}
        </button>
    `;

    document.querySelectorAll(".quiz-option")
        .forEach(button => {

            button.addEventListener("click", function () {

                checkAnswer(
                    Number(this.dataset.index)
                );

            });

        });

    document.getElementById("nextQuestion")
        .addEventListener("click", nextQuestion);
}

function checkAnswer(selected) {

    if (answered) return;

    answered = true;

    const correct = questions[currentQuestion].answer;

    const feedback = document.getElementById("quizFeedback");

    if (selected === correct) {

        score++;

        feedback.textContent = "Correct! Well done.";

        feedback.style.color = "green";

    } else {

        feedback.textContent =
            "Incorrect. Correct answer: " +
            questions[currentQuestion].options[correct];

        feedback.style.color = "red";
    }

    document.querySelectorAll(".quiz-option")
        .forEach(button => {

            button.disabled = true;

            const index = Number(button.dataset.index);

            if (index === correct) {
                button.style.borderColor = "green";
            }

        });

    document.getElementById("nextQuestion")
        .style.display = "inline-block";
}

function nextQuestion() {

    currentQuestion++;

    if (currentQuestion < questions.length) {

        showQuestion();

    } else {

        showResults();

    }
}

function showResults() {

    const percentage = Math.round(
        (score / questions.length) * 100
    );

    quizArea.innerHTML = `
        <h2>Quiz Completed!</h2>

        <h1>${score}/${questions.length}</h1>

        <h3>${percentage}% Score</h3>

        <p>
            ${
                percentage >= 80
                ? "Excellent! You have strong phishing awareness."
                : percentage >= 60
                ? "Good effort! Keep learning cybersecurity."
                : "Keep practicing and improve your security awareness."
            }
        </p>

        <button id="restartQuiz" class="btn primary">
            Try Again
        </button>
    `;

    document.getElementById("restartQuiz")
        .addEventListener("click", function () {

            score = 0;
            currentQuestion = 0;

            showQuestion();

        });
}

// Educational Website URL Analyzer

const checkWebsiteButton =
    document.getElementById("checkWebsite");

checkWebsiteButton.addEventListener("click", function () {

    const input = document.getElementById("websiteURL").value.trim();

    const result = document.getElementById("scanResult");

    if (!input) {
        result.textContent = "Please enter a URL first.";
        return;
    }

    let url;

    try {
        url = new URL(
            /^https?:\/\//i.test(input)
                ? input
                : "https://" + input
        );

    } catch (error) {

        result.textContent = "Invalid URL format.";
        return;
    }

    if (!["http:", "https:"].includes(url.protocol)) {
        result.textContent = "Unsupported URL protocol.";
        return;
    }

    const warnings = [];

    const hostname = url.hostname.toLowerCase();

    // Check HTTPS
    if (url.protocol !== "https:") {
        warnings.push(
            "Website does not use HTTPS encryption."
        );
    }

    // Check IP address
    const ipPattern =
        /^(?:\d{1,3}\.){3}\d{1,3}$/;

    if (ipPattern.test(hostname)) {
        warnings.push(
            "Website uses an IP address instead of a domain name."
        );
    }

    // Check suspicious characters
    if (hostname.includes("@")) {
        warnings.push(
            "URL contains an unusual @ character."
        );
    }

    // Check punycode
    if (hostname.includes("xn--")) {
        warnings.push(
            "Domain contains encoded international characters."
        );
    }

    // Check excessive subdomains
    if (hostname.split(".").length > 4) {
        warnings.push(
            "Domain contains an unusually large number of subdomains."
        );
    }

    // Check suspicious URL keywords
    const suspiciousWords = [
        "login",
        "verify",
        "account",
        "password",
        "secure",
        "update"
    ];

    if (
        suspiciousWords.some(word =>
            url.href.toLowerCase().includes(word)
        )
    ) {
        warnings.push(
            "URL contains keywords commonly used in account-related lures."
        );
    }

    // Display result safely
    const report = document.createElement("div");

    report.className = "scan-report";

    const heading = document.createElement("h4");

    heading.textContent =
        warnings.length > 0
            ? "Potential Warning Signs Found"
            : "No Basic Warning Signs Found";

    report.appendChild(heading);

    if (warnings.length > 0) {

        warnings.forEach(warning => {

            const item = document.createElement("p");

            item.textContent = "⚠ " + warning;

            report.appendChild(item);

        });

    } else {

        const message = document.createElement("p");

        message.textContent =
            "This URL passed the basic pattern checks. " +
            "This does not guarantee that the website is safe.";

        report.appendChild(message);
    }

    const disclaimer = document.createElement("p");

    disclaimer.textContent =
        "This is a basic educational check, not a security verdict.";

    report.appendChild(disclaimer);

    result.replaceChildren(report);

});

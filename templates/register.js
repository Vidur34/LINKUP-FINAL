async function loaddata() {
    const read = await fetch("login.json");
    if (!read.ok) {
        return {};
    }
    return await read.json();
}

async function writedata(data) {
    // This REQUIRES a backend to work
    await fetch("info.json", {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify(data)
    });
}

document.querySelector("#register").addEventListener("click", async () => {

    const usernameInput = document.querySelector("#username");
    const passwordInput = document.querySelector("#password");
    const confirmPasswordInput = document.querySelector("#confirm_password");
    const emailInput = document.querySelector("#email");

    const username = usernameInput.value.trim();
    const pwd = passwordInput.value.trim();
    const cpwd = confirmPasswordInput.value.trim();
    const email = emailInput.value.trim();

    if (!username || !pwd || !cpwd || !email) {
        alert("Please fill all fields");
        return;
    }

    if (pwd !== cpwd) {
        alert("Passwords do not match");
        passwordInput.value = "";
        confirmPasswordInput.value = "";
        return;
    }

    if (!email.includes("@") || !email.includes(".")) {
        alert("Please enter a valid email address");
        return;
    }

    const data = await loaddata();

    if (username in data) {
        alert("Username already exists");
        return;
    }

    data[username] = {
        password: pwd,
        email: email
    };

    await writedata(data);

    alert("Registration successful");
    window.location.href = "login.html";
});

document.querySelector("#reset").addEventListener("click", () => {
    document.querySelector("#username").value = "";
    document.querySelector("#password").value = "";
    document.querySelector("#confirm_password").value = "";
    document.querySelector("#email").value = "";
});

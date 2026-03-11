async function loadUsers() {
    const response = await fetch("login.json");
    if (!response.ok) {
        throw new Error("Unable to load user data");
    }
    return await response.json();
}

document.querySelector("#login").addEventListener("click", async () => {
    const username = document.querySelector("#username").value.trim();
    const password = document.querySelector("#password").value.trim();

    if (!username || !password) {
        alert("Please fill all fields");
        return;
    }

    try {
        const users = await loadUsers();

        if (users[username] && users[username] === password) {
            alert("Login successful");
            window.location.href = "chats.html";
            document.querySelector("#remember").addEventListener("change",(event)=>{
           if(event.target.checked){
                 alert("Remember me checked");
}}
)
        } else {
            alert("Invalid username or password");
        }
    } catch (err) {
        alert("Error loading login data");
        console.error(err);
    }
});
document.querySelector("#reset").addEventListener("click",()=>{
    const usernameField=document.querySelector("#username");
    const passwordField=document.querySelector("#password");
    usernameField.value="";
    passwordField.value="";
})


const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const session = require("express-session");
const path = require("path");
require("dotenv").config();

const app = express();

app.use(express.json());

// Session configuration
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    maxAge: 60 * 60 * 1000
  }
}));

// Connect to MongoDB
mongoose.connect("mongodb://127.0.0.1:27017/MongoPractice")
  .then(() => console.log("MongoDB connected successfully"))
  .catch((error) => console.log(error));

// Existing User Schema and Model
const userSchema = new mongoose.Schema({
  name: String,
  email: String,
  age: Number,
  role: String
});

const User = mongoose.model("User", userSchema, "users");

// New Account Schema and Model
const accountSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    unique: true,
    trim: true
  },
  passwordHash: {
    type: String,
    required: true
  }
});

const Account = mongoose.model("Account", accountSchema, "accounts");

// Registration API
app.post("/register", async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        message: "Username and password are required"
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        message: "Password must be at least 8 characters"
      });
    }

    const existingAccount = await Account.findOne({ username });

    if (existingAccount) {
      return res.status(409).json({
        message: "Username already exists"
      });
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const newAccount = new Account({
      username,
      passwordHash
    });

    await newAccount.save();

    res.status(201).json({
      message: "Registration successful"
    });

  } catch (error) {
    res.status(500).json({
      message: "Registration failed"
    });
  }
});

// Login API
app.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    const account = await Account.findOne({ username });

    if (!account) {
      return res.status(401).json({
        message: "Invalid username or password"
      });
    }

    const passwordMatch = await bcrypt.compare(
      password,
      account.passwordHash
    );

    if (!passwordMatch) {
      return res.status(401).json({
        message: "Invalid username or password"
      });
    }

    req.session.userId = account._id.toString();
    req.session.username = account.username;

    res.json({
      message: "Login successful"
    });

  } catch (error) {
    res.status(500).json({
      message: "Login failed"
    });
  }
});

// Check login session
app.get("/auth/check", (req, res) => {
  if (!req.session.userId) {
    return res.status(401).json({
      message: "Please log in"
    });
  }

  res.json({
    loggedIn: true,
    username: req.session.username
  });
});

// Logout API
app.post("/logout", (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");

    res.json({
      message: "Logged out successfully"
    });
  });
});

// Protect the home page
app.get("/home.html", (req, res) => {
  if (!req.session.userId) {
    return res.redirect("/login.html");
  }

  res.sendFile(path.join(__dirname, "public", "home.html"));
});

// Serve frontend pages
app.use(express.static(path.join(__dirname, "public")));

// Default page
app.get("/", (req, res) => {
  res.redirect("/login.html");
});

// Existing API - Insert one user
app.post("/users", async (req, res) => {
  try {
    const newUser = new User(req.body);
    await newUser.save();

    res.status(201).json({
      message: "User inserted successfully",
      data: newUser
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Existing API - Insert multiple users
app.post("/users/bulk", async (req, res) => {
  try {
    const users = await User.insertMany(req.body);

    res.status(201).json({
      message: "Multiple users inserted successfully",
      data: users
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Existing API - Fetch all users
app.get("/users", async (req, res) => {
  try {
    const users = await User.find();
    res.json(users);
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Start server after database connection
mongoose.connection.once("open", () => {
  app.listen(8000, () => {
    console.log("Server running on http://localhost:8000");
  });
});


const express = require('express');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const helmet = require('helmet');
const limiter = require('express-rate-limit');

const userModel = require('./schemas/userSchema');
const flatModel = require('./schemas/flatSchema');
const visitorModel = require('./schemas/visitorSchema');

require('dotenv').config();

// Server creation
const app = express();

app.use(express.json());
app.use(helmet());


// Rate Limiting

const rateLimit = limiter.rateLimit({
    windowMs: 5 * 60 * 1000,
    limit: 5,
    message: "Too many requests"
});

app.use("/login", rateLimit);
app.use("/register", rateLimit);


// JWT Middleware

function middleware(req, res, next) {

    let auth = req.headers.authorization;

    if (!auth) {
        return res.status(401).send({
            "message": "Unauthorized user"
        });
    }

    let token = auth.split(" ")[1];

    if (!token) {
        return res.status(401).send({
            "message": "Token is missing"
        });
    }

    jwt.verify(token, process.env.secret_key, (err, success) => {

        if (err) {
            return res.status(401).send({
                "message": "Invalid token"
            });
        }

        req.user = success;
        next();

    });
}


// Resident Middleware

function checkUser(req, res, next) {

    if (req.user.role === "user") {
        next();
    }
    else {
        res.status(403).send({
            "message": "Only residents can access this route"
        });
    }
}


// Admin Middleware

function checkAdmin(req, res, next) {

    if (req.user.role === "admin") {
        next();
    }
    else {
        res.status(403).send({
            "message": "Only security guards can access this route"
        });
    }
}


// COMMON ROUTES


// Register Endpoint

app.post("/register", async (req, res) => {

    let userData = req.body;

    try {

        // Public registration is only for residents
        if (userData.role && userData.role !== "user") {
            return res.status(403).send({
                "message": "Admin registration is not allowed"
            });
        }

        userData.role = "user";

        let hashedPassword = await bcrypt.hash(userData.password, 10);

        userData.password = hashedPassword;

        let data = await userModel.create(userData);

        res.status(201).send({
            "message": "Resident registered successfully"
        });

    }
    catch (err) {

        if (err.code === 11000) {
            return res.status(409).send({
                "message": "Email already exists"
            });
        }

        res.status(400).send({
            "message": "Registration failed",
            "error": err.message
        });
    }

});


// Login Endpoint

app.post("/login", async (req, res) => {

    let userData = req.body;

    try {

        let data = await userModel.findOne({
            email: userData.email
        });

        if (!data) {
            return res.status(404).send({
                "message": "Email not found"
            });
        }

        let success = await bcrypt.compare(
            userData.password,
            data.password
        );

        if (!success) {
            return res.status(401).send({
                "message": "Password not valid"
            });
        }

        jwt.sign(
            {
                id: data._id,
                email: data.email,
                role: data.role
            },
            process.env.secret_key,
            { expiresIn: "1d" },
            (err, token) => {

                if (err) {
                    return res.status(500).send({
                        "message": "Token generation failed"
                    });
                }

                res.status(200).send({
                    "message": "Login successful",
                    "token": token,
                    "role": data.role
                });

            }
        );

    }
    catch (err) {

        res.status(500).send({
            "message": "Login failed",
            "error": err.message
        });

    }

});


// RESIDENT AND ADMIN COMMON ROUTES


// View Visitors
// Resident sees only their visitors
// Admin sees all visitors

app.get("/Visitors", middleware, async (req, res) => {

    try {

        let data;

        if (req.user.role === "user") {

            data = await visitorModel.find({
                userId: req.user.id
            })
            .populate("userId")
            .populate("adminId")
            .populate("flatId");

        }
        else if (req.user.role === "admin") {

            data = await visitorModel.find()
            .populate("userId")
            .populate("adminId")
            .populate("flatId");

        }
        else {
            return res.status(403).send({
                "message": "Access denied"
            });
        }

        res.status(200).send(data);

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to fetch visitors",
            "error": err.message
        });

    }

});


// View Specific Visitor

app.get("/Visitors/:id", middleware, async (req, res) => {

    let id = req.params.id;

    try {

        let data;

        if (req.user.role === "user") {

            data = await visitorModel.findOne({
                _id: id,
                userId: req.user.id
            });

        }
        else if (req.user.role === "admin") {

            data = await visitorModel.findById(id);

        }
        else {
            return res.status(403).send({
                "message": "Access denied"
            });
        }

        if (!data) {
            return res.status(404).send({
                "message": "Visitor not found"
            });
        }

        res.status(200).send(data);

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to fetch visitor",
            "error": err.message
        });

    }

});


// RESIDENT ROUTES


// View Pending Visitor Requests

app.get("/VisitorRequests", middleware, checkUser, async (req, res) => {

    try {

        let data = await visitorModel.find({
            userId: req.user.id,
            status: "Pending"
        })
        .populate("adminId")
        .populate("flatId");

        res.status(200).send(data);

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to fetch visitor requests",
            "error": err.message
        });

    }

});


// Approve Visitor

app.patch("/ApproveVisitor/:id", middleware, checkUser, async (req, res) => {

    let id = req.params.id;

    try {

        let data = await visitorModel.findOneAndUpdate(
            {
                _id: id,
                userId: req.user.id,
                status: "Pending"
            },
            {
                status: "Approved"
            },
            {
                new: true,
                runValidators: true
            }
        );

        if (!data) {
            return res.status(404).send({
                "message": "Pending visitor request not found"
            });
        }

        res.status(200).send({
            "message": "Visitor approved successfully",
            "data": data
        });

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to approve visitor",
            "error": err.message
        });

    }

});


// Reject Visitor

app.patch("/RejectVisitor/:id", middleware, checkUser, async (req, res) => {

    let id = req.params.id;

    try {

        let data = await visitorModel.findOneAndUpdate(
            {
                _id: id,
                userId: req.user.id,
                status: "Pending"
            },
            {
                status: "Rejected"
            },
            {
                new: true,
                runValidators: true
            }
        );

        if (!data) {
            return res.status(404).send({
                "message": "Pending visitor request not found"
            });
        }

        res.status(200).send({
            "message": "Visitor rejected successfully",
            "data": data
        });

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to reject visitor",
            "error": err.message
        });

    }

});


// View My Visitor History

app.get("/MyVisitorHistory", middleware, checkUser, async (req, res) => {

    try {

        let data = await visitorModel.find({
            userId: req.user.id
        })
        .populate("adminId")
        .populate("flatId")
        .sort({ createdAt: -1 });

        res.status(200).send(data);

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to fetch visitor history",
            "error": err.message
        });

    }

});


// View My Flat Details

app.get("/Flats/:flatNumber", middleware, checkUser, async (req, res) => {

    let flatNumber = req.params.flatNumber;

    try {

        let data = await flatModel.findOne({
            flatNumber: flatNumber,
            userId: req.user.id
        }).populate("userId");

        if (!data) {
            return res.status(404).send({
                "message": "Flat not found"
            });
        }

        res.status(200).send(data);

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to fetch flat details",
            "error": err.message
        });

    }

});


// SECURITY GUARD ROUTES


// Add New Visitor

app.post("/AddVisitor", middleware, checkAdmin, async (req, res) => {

    let body = req.body;

    try {

        // Find the flat using flatId
        let flatData = await flatModel.findById(body.flatId);

        if (!flatData) {
            return res.status(404).send({
                "message": "Flat not found"
            });
        }

        // Find the resident linked to the flat
        let userData = await userModel.findById(flatData.userId);

        if (!userData || userData.role !== "user") {
            return res.status(400).send({
                "message": "Valid resident not found for this flat"
            });
        }

        let visitorData = {

            userId: flatData.userId,
            adminId: req.user.id,
            flatId: flatData._id,
            visitorName: body.visitorName,
            phone: body.phone,
            purpose: body.purpose,
            status: "Pending"

        };

        let data = await visitorModel.create(visitorData);

        res.status(201).send({
            "message": "Visitor added successfully",
            "data": data
        });

    }
    catch (err) {

        res.status(400).send({
            "message": "Unable to add visitor",
            "error": err.message
        });

    }

});






// Add Flat
app.post("/AddFlat", async (req, res) => {
    try {
        let body = req.body;

        let data = await flatModel.create({
            userId: body.userId,
            flatNumber: body.flatNumber,
            block: body.block,
            floor: body.floor,
            status: body.status || "Occupied"
        });

        res.status(201).json({
            message: "Flat added successfully",
            data: data
        });
    }
    catch (err) {
        res.status(500).json({
            message: err.message
        });
    }
});


// Search Visitor by Name

app.get("/SearchVisitor/:name", middleware, checkAdmin, async (req, res) => {

    let visitorName = req.params.name;

    try {

        let data = await visitorModel.find({
            visitorName: {
                $regex: visitorName,
                $options: "i"
            }
        })
        .populate("userId")
        .populate("adminId")
        .populate("flatId");

        if (data.length === 0) {
            return res.status(404).send({
                "message": "Visitor not found"
            });
        }

        res.status(200).send(data);

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to search visitor",
            "error": err.message
        });

    }

});


// View Today's Visitors

app.get("/TodayVisitors", middleware, checkAdmin, async (req, res) => {

    try {

        let today = new Date().toLocaleDateString();

        let data = await visitorModel.find({
            date: today
        })
        .populate("userId")
        .populate("flatId");

        res.status(200).send(data);

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to fetch today's visitors",
            "error": err.message
        });

    }

});


// Check In Visitor

app.patch("/CheckIn/:id", middleware, checkAdmin, async (req, res) => {

    let id = req.params.id;

    try {

        let data = await visitorModel.findOneAndUpdate(
            {
                _id: id,
                status: "Approved"
            },
            {
                status: "Checked In",
                entryTime: new Date()
            },
            {
                new: true,
                runValidators: true
            }
        );

        if (!data) {
            return res.status(404).send({
                "message": "Approved visitor not found"
            });
        }

        res.status(200).send({
            "message": "Visitor checked in successfully",
            "data": data
        });

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to check in visitor",
            "error": err.message
        });

    }

});


// Check Out Visitor

app.patch("/CheckOut/:id", middleware, checkAdmin, async (req, res) => {

    let id = req.params.id;

    try {

        let data = await visitorModel.findOneAndUpdate(
            {
                _id: id,
                status: "Checked In"
            },
            {
                status: "Checked Out",
                exitTime: new Date()
            },
            {
                new: true,
                runValidators: true
            }
        );

        if (!data) {
            return res.status(404).send({
                "message": "Checked-in visitor not found"
            });
        }

        res.status(200).send({
            "message": "Visitor checked out successfully",
            "data": data
        });

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to check out visitor",
            "error": err.message
        });

    }

});


// View All Visitor Records

app.get("/AllVisitors", middleware, checkAdmin, async (req, res) => {

    try {

        let data = await visitorModel.find()
        .populate("userId")
        .populate("adminId")
        .populate("flatId")
        .sort({ createdAt: -1 });

        res.status(200).send(data);

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to fetch all visitors",
            "error": err.message
        });

    }

});


// View All Flats

app.get("/Flats", middleware, checkAdmin, async (req, res) => {

    try {

        let data = await flatModel.find()
        .populate("userId");

        res.status(200).send(data);

    }
    catch (err) {

        res.status(500).send({
            "message": "Unable to fetch flats",
            "error": err.message
        });

    }

});


// MongoDB Connection

mongoose.connect(process.env.MONGO_URI)
.then(() => {
    console.log("Connected to MongoDB");
})
.catch((err) => {
    console.log(err);
});


// Server

app.listen(process.env.port, () => {
    console.log("Server started on port 3000");
});
